"""
Tests for authentication module.
"""

import unittest
from unittest.mock import Mock, patch

from ttyd_cli.auth import (
    AuthResult,
    _build_cf_cookie,
    _cloudflare_jwt_result,
    _complete_ttyd_auth_through_cloudflare,
    _format_cf_cookies,
    _get_ttyd_token,
    authenticate,
)
from ttyd_cli.exceptions import InvalidAuthorization


class _FakeCookie:
    def __init__(self, name, value):
        self.name = name
        self.value = value


class _FakeCookieJar(list):
    def __init__(self, cookies=None):
        super().__init__(cookies or [])
        self.set_calls = []

    def set(self, name, value):
        self.set_calls.append((name, value))


class TestAuthentication(unittest.TestCase):
    """Test cases for authentication."""

    def test_format_cf_cookies_app_session_first(self):
        """Test Cloudflare cookie ordering for tunnel WebSocket handshakes."""
        cookie = _format_cf_cookies("jwt", "app-session")
        self.assertEqual(cookie, "CF_AppSession=app-session; CF_Authorization=jwt")

    def test_cloudflare_jwt_result_uses_access_token_header(self):
        """Test Cloudflare JWT auth result includes raw Access token header."""
        result = _cloudflare_jwt_result("jwt", "CF_Authorization=jwt")

        self.assertEqual(result.cookie, "CF_Authorization=jwt")
        self.assertEqual(result.headers, ["cf-access-token: jwt"])

    @patch("ttyd_cli.auth.Session")
    def test_build_cf_cookie_includes_app_session_first(self, mock_session_cls):
        """Test auto-built Cloudflare cookies include CF_AppSession first."""
        cookie_jar = _FakeCookieJar([_FakeCookie("CF_AppSession", "app-session")])
        session = mock_session_cls.return_value
        session.cookies = cookie_jar
        response = Mock()
        response.url = "https://ttyd.example.com"
        session.get.return_value = response

        cookie = _build_cf_cookie("https://ttyd.example.com", "jwt", True)

        self.assertEqual(cookie, "CF_AppSession=app-session; CF_Authorization=jwt")
        self.assertEqual(cookie_jar.set_calls, [("CF_Authorization", "jwt")])

    @patch("ttyd_cli.auth.Session")
    def test_build_cf_cookie_rejects_access_redirect(self, mock_session_cls):
        """Test Cloudflare Access redirect means the pasted JWT is invalid."""
        session = mock_session_cls.return_value
        session.cookies = _FakeCookieJar()
        response = Mock()
        response.url = "https://team.cloudflareaccess.com/login"
        session.get.return_value = response

        self.assertIsNone(_build_cf_cookie("https://ttyd.example.com", "jwt", True))

    @patch("ttyd_cli.auth.Session")
    def test_get_ttyd_token_through_cloudflare_access(self, mock_session_cls):
        """Test ttyd /token request includes both Basic and Cloudflare auth."""
        session = mock_session_cls.return_value
        response = Mock()
        response.status_code = 200
        response.json.return_value = {"token": "ttyd-token"}
        session.get.return_value = response
        access_auth = AuthResult(
            cookie="CF_AppSession=app-session; CF_Authorization=jwt",
            headers=["cf-access-token: jwt"],
        )

        token = _get_ttyd_token("https://ttyd.example.com/", "user:pass", False, access_auth)

        self.assertEqual(token, "ttyd-token")
        session.get.assert_called_once_with(
            "https://ttyd.example.com/token",
            headers={
                "cf-access-token": "jwt",
                "Cookie": "CF_AppSession=app-session; CF_Authorization=jwt",
                "Authorization": "Basic dXNlcjpwYXNz",
            },
        )

    @patch("ttyd_cli.auth.Session")
    def test_complete_cloudflare_auth_without_ttyd_credentials(self, mock_session_cls):
        """Test ttyd Basic auth is reported clearly after Cloudflare Access."""
        session = mock_session_cls.return_value
        response = Mock()
        response.status_code = 401
        response.url = "https://ttyd.example.com"
        session.get.return_value = response

        with self.assertRaises(InvalidAuthorization) as cm:
            _complete_ttyd_auth_through_cloudflare(
                "https://ttyd.example.com",
                None,
                True,
                AuthResult(cookie="CF_Authorization=jwt"),
            )

        self.assertEqual(str(cm.exception), "Credential Required")

    @patch("ttyd_cli.auth._get_ttyd_token")
    @patch("ttyd_cli.auth.Session")
    def test_complete_cloudflare_auth_with_ttyd_credentials(
        self,
        mock_session_cls,
        mock_get_ttyd_token,
    ):
        """Test ttyd token is added when origin requests Basic auth."""
        session = mock_session_cls.return_value
        response = Mock()
        response.status_code = 401
        response.url = "https://ttyd.example.com"
        session.get.return_value = response
        mock_get_ttyd_token.return_value = "ttyd-token"
        access_auth = AuthResult(cookie="CF_Authorization=jwt", headers=["cf-access-token: jwt"])

        result = _complete_ttyd_auth_through_cloudflare(
            "https://ttyd.example.com",
            "user:pass",
            True,
            access_auth,
        )

        self.assertIs(result, access_auth)
        self.assertEqual(result.token, "ttyd-token")
        mock_get_ttyd_token.assert_called_once_with(
            "https://ttyd.example.com",
            "user:pass",
            True,
            access_auth,
        )

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_no_credential(self, mock_webpage_cls):
        """Test authentication without credentials (no auth needed)."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.url = "http://localhost:7681"
        mock_page.get.return_value = mock_response

        result = authenticate("http://localhost:7681", None, True)
        self.assertIsNone(result.token)
        self.assertIsNone(result.cookie)
        self.assertIsNone(result.headers)

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_with_credential(self, mock_webpage_cls):
        """Test authentication with credentials."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 401
        mock_response.url = "http://localhost:7681"
        mock_page.get.return_value = mock_response
        mock_page.token.return_value = "test_token"

        result = authenticate("http://localhost:7681", "user:pass", True)
        self.assertEqual(result.token, "test_token")

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_invalid_credentials(self, mock_webpage_cls):
        """Test authentication with invalid credentials."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 401
        mock_response.url = "http://localhost:7681"
        mock_page.get.return_value = mock_response
        mock_page.token.side_effect = InvalidAuthorization("Credential Invalid")

        with self.assertRaises(InvalidAuthorization):
            authenticate("http://localhost:7681", "wrong:creds", True)

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_no_credential_server_error(self, mock_webpage_cls):
        """Test authentication with server error and no credentials."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 500
        mock_response.url = "http://localhost:7681"
        mock_page.get.return_value = mock_response

        with self.assertRaises(InvalidAuthorization):
            authenticate("http://localhost:7681", None, True)

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_no_verify_ssl(self, mock_webpage_cls):
        """Test authentication with SSL verification disabled."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.url = "http://localhost:7681"
        mock_page.get.return_value = mock_response

        authenticate("https://localhost:7681", None, False)
        mock_page.get.assert_called_once()
        _, kwargs = mock_page.get.call_args
        self.assertFalse(kwargs.get("verify", True))

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_cloudflare_access_detected(self, mock_webpage_cls):
        """Test Cloudflare Access redirect detection."""
        mock_page = mock_webpage_cls.return_value
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.url = "https://example.cloudflareaccess.com/login"
        mock_page.get.return_value = mock_response

        with (
            patch("ttyd_cli.auth._authenticate_cloudflare") as mock_cf,
            patch("ttyd_cli.auth._complete_ttyd_auth_through_cloudflare") as mock_complete,
        ):
            access_auth = AuthResult(cookie="CF_Authorization=test")
            mock_cf.return_value = access_auth
            mock_complete.return_value = access_auth
            result = authenticate("https://ttyd.example.com", None, True)
            mock_cf.assert_called_once_with("https://ttyd.example.com", True, None, None, False)
            mock_complete.assert_called_once_with(
                "https://ttyd.example.com",
                None,
                True,
                access_auth,
            )
            self.assertEqual(result.cookie, "CF_Authorization=test")

    @patch("ttyd_cli.auth.WebPage")
    def test_authenticate_server_not_accessible(self, mock_webpage_cls):
        """Test authentication when server is not accessible."""
        mock_page = mock_webpage_cls.return_value
        mock_page.get.side_effect = ConnectionError("Connection refused")

        with self.assertRaises(InvalidAuthorization):
            authenticate("http://localhost:7681", None, True)


if __name__ == "__main__":
    unittest.main()
