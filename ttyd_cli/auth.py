"""
Authentication and web session handling.
"""

import base64
import json
import shutil
import subprocess
import sys
import time
import webbrowser
from dataclasses import dataclass
from pathlib import Path

from requests import Session

from .exceptions import InvalidAuthorization

CF_SESSION_DIR = Path.home() / ".config" / "ttyd-cli"
CF_SESSION_FILE = CF_SESSION_DIR / "cloudflare_session.json"
CF_ACCESS_TOKEN_HEADER = "cf-access-token"


@dataclass
class AuthResult:
    """
    Authentication result carrying token, cookie, and/or extra headers.

    Attributes:
        token: Basic auth token for TTYD's /token endpoint (or None)
        cookie: Cookie string for WebSocket connection (e.g. "CF_AppSession=...")
        headers: Extra WebSocket headers (e.g. cf-access-token or service token headers)
    """

    token: str | None = None
    cookie: str | None = None
    headers: list[str] | None = None


class WebPage(Session):
    """
    HTTP session handler for TTYD authentication.
    """

    def __init__(self, url: str, verify: bool = True) -> None:
        """
        Initialize web session.

        Args:
            url: Base URL of the TTYD server
            verify: Whether to verify SSL certificates
        """
        super().__init__()
        self.verify: bool = verify
        self.url: str = url

    def token(self, username: str, password: str) -> str:
        """
        Retrieve authentication token using basic auth.

        Args:
            username: Username for authentication
            password: Password for authentication

        Returns:
            str: Authentication token

        Raises:
            InvalidAuthorization: If credentials are invalid
        """
        b = base64.b64encode(f"{username}:{password}".encode()).decode()
        self.headers["Authorization"] = f"Basic {b}"
        response = self.get(self.url.rstrip("/") + "/token", verify=self.verify)

        if response.status_code == 200:
            return response.json()["token"]

        raise InvalidAuthorization("Credential Invalid")

    def check(self) -> None:
        """
        Check if server is accessible.

        Raises:
            InvalidAuthorization: If server is not accessible
        """
        if self.get(self.url, verify=self.verify).status_code != 200:
            raise InvalidAuthorization("Server not accessible")


# ---------------------------------------------------------------------------
# Cloudflare Access helpers
# ---------------------------------------------------------------------------


def _is_jwt_expired(jwt: str) -> bool:
    """Check if a JWT has expired by decoding its ``exp`` claim."""
    try:
        payload = jwt.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        exp = claims.get("exp")
        if exp is None:
            return False
        return time.time() >= exp
    except Exception:
        return True


def _load_cached_session(url: str) -> str | None:
    """Load a cached CF_Authorization JWT for *url* if still valid."""
    if not CF_SESSION_FILE.exists():
        return None
    try:
        data = json.loads(CF_SESSION_FILE.read_text())
        entry = data.get(url)
        if not entry:
            return None
        jwt = entry.get("jwt")
        if not jwt or _is_jwt_expired(jwt):
            return None
        return jwt
    except (json.JSONDecodeError, KeyError):
        return None


def _save_cached_session(url: str, jwt: str) -> None:
    """Persist a CF_Authorization JWT for *url* to the cache file."""
    CF_SESSION_DIR.mkdir(parents=True, exist_ok=True)
    data: dict = {}
    if CF_SESSION_FILE.exists():
        try:
            data = json.loads(CF_SESSION_FILE.read_text())
        except json.JSONDecodeError:
            pass
    data[url] = {"jwt": jwt}
    CF_SESSION_FILE.write_text(json.dumps(data, indent=2))


def _remove_cached_session(url: str) -> None:
    """Remove a cached session entry for *url*."""
    if not CF_SESSION_FILE.exists():
        return
    try:
        data = json.loads(CF_SESSION_FILE.read_text())
        data.pop(url, None)
        CF_SESSION_FILE.write_text(json.dumps(data, indent=2))
    except (json.JSONDecodeError, KeyError):
        pass


def _format_cf_cookies(jwt: str, app_session: str | None = None) -> str:
    """
    Format Cloudflare Access cookies for a WebSocket handshake.

    CF_AppSession is intentionally sent before CF_Authorization. Some
    Cloudflare Tunnel/WebSocket paths have been sensitive to cookie order.
    """
    cookies = []
    if app_session:
        cookies.append(f"CF_AppSession={app_session}")
    cookies.append(f"CF_Authorization={jwt}")
    return "; ".join(cookies)


def _cloudflare_jwt_result(jwt: str, cookie: str | None = None) -> AuthResult:
    """
    Build an AuthResult for a Cloudflare Access JWT.

    Cloudflare documents cf-access-token as the raw-header equivalent of the
    CF_Authorization cookie for non-browser requests.
    """
    return AuthResult(
        cookie=cookie or _format_cf_cookies(jwt),
        headers=[f"{CF_ACCESS_TOKEN_HEADER}: {jwt}"],
    )


def _header_lines_to_dict(headers: list[str] | None) -> dict[str, str]:
    """Convert websocket-client style header lines into a requests header dict."""
    result = {}
    for header in headers or []:
        name, _, value = header.partition(":")
        if name and value:
            result[name] = value.strip()
    return result


def _http_headers_for_auth(auth: AuthResult) -> dict[str, str]:
    """Build HTTP request headers for an AuthResult."""
    headers = _header_lines_to_dict(auth.headers)
    if auth.cookie:
        headers["Cookie"] = auth.cookie
    return headers


def _get_ttyd_token(
    url: str,
    credential: str,
    verify: bool,
    access_auth: AuthResult | None = None,
) -> str:
    """Retrieve a ttyd AuthToken, optionally through Cloudflare Access."""
    username, password = credential.split(":", 1)
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode()
    headers = _http_headers_for_auth(access_auth or AuthResult())
    headers["Authorization"] = f"Basic {encoded}"

    session = Session()
    session.verify = verify
    response = session.get(url.rstrip("/") + "/token", headers=headers)
    if response.status_code == 200:
        return response.json()["token"]

    raise InvalidAuthorization("Credential Invalid")


def _complete_ttyd_auth_through_cloudflare(
    url: str,
    credential: str | None,
    verify: bool,
    access_auth: AuthResult,
) -> AuthResult:
    """
    Check the ttyd origin after Cloudflare Access and add ttyd auth if needed.
    """
    session = Session()
    session.verify = verify
    try:
        response = session.get(
            url,
            headers=_http_headers_for_auth(access_auth),
            allow_redirects=True,
        )
    except Exception as e:
        raise InvalidAuthorization(f"Server not accessible: {e}")

    if "cloudflareaccess.com" in response.url:
        raise InvalidAuthorization("Cloudflare Access authentication failed")

    if response.status_code == 200:
        return access_auth

    if response.status_code == 401:
        if not credential:
            raise InvalidAuthorization("Credential Required")
        access_auth.token = _get_ttyd_token(url, credential, verify, access_auth)
        return access_auth

    raise InvalidAuthorization(f"Server not accessible: HTTP {response.status_code}")


def _build_cf_cookie(url: str, jwt: str, verify: bool) -> str | None:
    """
    Build a cookie string with Cloudflare Access cookies.

    Makes an HTTP request to *url* with the CF_Authorization cookie.
    Cloudflare validates the JWT and sets CF_AppSession in the response.

    Returns None if Cloudflare redirects back to Access, indicating that the
    JWT is invalid or expired.
    """
    session = Session()
    session.verify = verify
    session.cookies.set("CF_Authorization", jwt)
    try:
        response = session.get(url, allow_redirects=True)
    except Exception:
        return _format_cf_cookies(jwt)

    # If redirected to cloudflareaccess.com, JWT is invalid/expired
    if "cloudflareaccess.com" in response.url:
        return None

    # Extract CF_AppSession from response cookies
    app_session = None
    for cookie in session.cookies:
        if cookie.name == "CF_AppSession":
            app_session = cookie.value
            break

    if app_session:
        return _format_cf_cookies(jwt, app_session)
    return _format_cf_cookies(jwt)


def _run_cloudflared_token(url: str) -> str | None:
    """Run ``cloudflared access token`` and return the JWT on stdout."""
    cloudflared = shutil.which("cloudflared")
    if not cloudflared:
        return None
    try:
        result = subprocess.run(
            [cloudflared, "access", "token", "--url", url],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    return None


def _get_cloudflared_token(url: str) -> str | None:
    """
    Obtain a CF_Authorization JWT via the ``cloudflared`` CLI.

    Tries ``cloudflared access token`` first (uses a cached cert).
    If that fails, runs ``cloudflared access login`` (opens a browser)
    and retries the token command.
    """
    jwt = _run_cloudflared_token(url)
    if jwt:
        return jwt

    cloudflared = shutil.which("cloudflared")
    if not cloudflared:
        return None

    print(
        "[*] Cloudflare Access: logging in via cloudflared (will open browser)...",
        file=sys.stderr,
    )
    try:
        subprocess.run(
            [cloudflared, "access", "login", "--url", url],
            timeout=180,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return _run_cloudflared_token(url)


def _browser_auth(url: str) -> tuple[str, str | None] | None:
    """
    Open the user's browser for Cloudflare Access authentication
    and prompt them to paste the CF_Authorization and CF_AppSession cookies.

    Returns (jwt, app_session) where app_session may be None if the user
    did not provide it.
    """
    print("[*] Opening browser for Cloudflare Access authentication...", file=sys.stderr)
    print(f"[*] URL: {url}", file=sys.stderr)
    webbrowser.open(url)
    print("", file=sys.stderr)
    print("After authenticating in the browser:", file=sys.stderr)
    print("  1. Open browser DevTools (F12)", file=sys.stderr)
    print("  2. Go to Application > Cookies", file=sys.stderr)
    print("  3. Find the 'CF_Authorization' cookie for the site", file=sys.stderr)
    print("  4. Copy its value", file=sys.stderr)
    print("", file=sys.stderr)
    try:
        jwt = input("Paste CF_Authorization cookie value: ").strip()
        if not jwt:
            return None
        print("", file=sys.stderr)
        print("  5. Find the 'CF_AppSession' cookie for the site", file=sys.stderr)
        print("  6. Copy its value (press Enter to skip if not found)", file=sys.stderr)
        app_session = input("Paste CF_AppSession cookie value (optional): ").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    return (jwt, app_session if app_session else None)


def _authenticate_cloudflare(
    url: str,
    verify: bool,
    cf_client_id: str | None = None,
    cf_client_secret: str | None = None,
    clear_cache: bool = False,
) -> AuthResult:
    """
    Authenticate against a Cloudflare Access-protected URL.

    Tries, in order:
      1. Service token headers (if cf_client_id + cf_client_secret provided)
      2. ``cloudflared`` CLI (token from cached cert, or browser login)
      3. Cached JWT from ``~/.config/ttyd-cli/cloudflare_session.json``
      4. Browser + manual cookie paste

    For methods 2–4, after obtaining a CF_Authorization JWT, the JWT is sent
    as cf-access-token for the WebSocket upgrade. An HTTP request is also made
    to the URL to obtain CF_AppSession when Cloudflare provides it.

    Raises:
        InvalidAuthorization: If all methods fail.
    """
    # Clear cache if requested
    if clear_cache:
        _remove_cached_session(url)
        print("[*] Cloudflare Access: cleared cached session", file=sys.stderr)

    # 1. Service token — uses headers, no cookies needed
    if cf_client_id and cf_client_secret:
        return AuthResult(
            headers=[
                f"CF-Access-Client-Id: {cf_client_id}",
                f"CF-Access-Client-Secret: {cf_client_secret}",
            ]
        )

    # 2. cloudflared CLI
    jwt = _get_cloudflared_token(url)
    if jwt:
        _save_cached_session(url, jwt)
        cookie = _build_cf_cookie(url, jwt, verify)
        if cookie:
            return _cloudflare_jwt_result(jwt, cookie)
        print(
            "[*] Cloudflare Access: cloudflared token was rejected", file=sys.stderr
        )

    # 3. Cached session
    if not clear_cache:
        jwt = _load_cached_session(url)
        if jwt:
            print("[*] Cloudflare Access: trying cached session", file=sys.stderr)
            cookie = _build_cf_cookie(url, jwt, verify)
            if cookie:
                return _cloudflare_jwt_result(jwt, cookie)
            print("[*] Cloudflare Access: cached JWT invalid or expired", file=sys.stderr)
            _remove_cached_session(url)

    # 4. Browser + manual paste
    result = _browser_auth(url)
    if result:
        jwt, app_session = result
        _save_cached_session(url, jwt)

        if app_session:
            return _cloudflare_jwt_result(jwt, _format_cf_cookies(jwt, app_session))

        # Try to auto-fetch CF_AppSession
        cookie = _build_cf_cookie(url, jwt, verify)
        if cookie:
            return _cloudflare_jwt_result(jwt, cookie)

        print(
            "[*] Cloudflare Access: could not obtain CF_AppSession. "
            "Please also provide the CF_AppSession cookie (step 5 in the instructions).",
            file=sys.stderr,
        )
        try:
            app_session = input("Paste CF_AppSession cookie value: ").strip()
        except (EOFError, KeyboardInterrupt):
            app_session = ""
        if app_session:
            return _cloudflare_jwt_result(jwt, _format_cf_cookies(jwt, app_session))

    raise InvalidAuthorization("Cloudflare Access authentication failed")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def authenticate(
    url: str,
    credential: str | None = None,
    verify: bool = True,
    cf_client_id: str | None = None,
    cf_client_secret: str | None = None,
    clear_cache: bool = False,
) -> AuthResult:
    """
    Authenticate with TTYD server and return an :class:`AuthResult`.

    Detects Cloudflare Access redirects automatically and handles
    authentication via service token, ``cloudflared`` CLI, cached JWT,
    or interactive browser login.

    Args:
        url: Base URL of the TTYD server
        credential: Optional credentials in format "username:password"
        verify: Whether to verify SSL certificates
        cf_client_id: Optional Cloudflare Access service token client ID
        cf_client_secret: Optional Cloudflare Access service token client secret
        clear_cache: If True, clear cached Cloudflare session before auth

    Returns:
        AuthResult with token, cookie, and/or headers for WebSocket connection

    Raises:
        InvalidAuthorization: If authentication fails
    """
    page = WebPage(url, verify)

    try:
        response = page.get(url, verify=verify)
    except Exception as e:
        raise InvalidAuthorization(f"Server not accessible: {e}")

    # Cloudflare Access redirect detection
    if "cloudflareaccess.com" in response.url:
        access_auth = _authenticate_cloudflare(
            url,
            verify,
            cf_client_id,
            cf_client_secret,
            clear_cache,
        )
        return _complete_ttyd_auth_through_cloudflare(url, credential, verify, access_auth)

    # No authentication required
    if response.status_code == 200:
        return AuthResult(token=None)

    # Basic auth (TTYD's built-in /token endpoint)
    if credential:
        username, password = credential.split(":", 1)
        return AuthResult(token=page.token(username, password))

    raise InvalidAuthorization("Credential Required")
