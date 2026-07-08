"""
Command-line interface for TTYD client.
"""

import argparse
import getpass
import sys

from .client import TTYDClient
from .exceptions import InvalidAuthorization


def _resolve_credential(credential: str | None, username: str | None) -> str | None:
    """Resolve ttyd credentials, prompting securely when only a username is provided."""
    if username:
        password = getpass.getpass("TTYD password: ")
        return f"{username}:{password}"

    if credential and ":" not in credential:
        password = getpass.getpass("TTYD password: ")
        return f"{credential}:{password}"

    return credential


def main() -> None:
    """
    Main entry point for CLI.
    """
    parser = argparse.ArgumentParser(
        description="TTYD WebSocket Terminal Client",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    parser.add_argument(
        "--url",
        type=str,
        required=True,
        help="TTYD server URL (e.g., http://example.com:7681)",
    )
    parser.add_argument(
        "--no-verify", action="store_true", help="Disable SSL certificate verification"
    )
    parser.add_argument(
        "--credential",
        type=str,
        help='TTYD credentials in format "username:password", or just "username" to prompt',
    )
    parser.add_argument(
        "--username",
        type=str,
        default=None,
        help="TTYD username; prompts securely for password",
    )
    parser.add_argument(
        "--cf-client-id",
        type=str,
        default=None,
        help="Cloudflare Access service token client ID",
    )
    parser.add_argument(
        "--cf-client-secret",
        type=str,
        default=None,
        help="Cloudflare Access service token client secret",
    )
    parser.add_argument(
        "--clear-cache",
        action="store_true",
        help="Clear cached Cloudflare Access session before connecting",
    )
    parser.add_argument(
        "args",
        metavar="ARGS",
        nargs="*",
        default=[],
        help="Arguments to pass to remote shell",
    )
    parser.add_argument("-c", type=str, default="", help="Command to execute on connection")

    args = parser.parse_args()
    if args.credential and args.username:
        parser.error("--credential and --username cannot be used together")

    try:
        credential = _resolve_credential(args.credential, args.username)

        # Create and run client
        client = TTYDClient(
            url=args.url,
            credential=credential,
            args=args.args,
            cmd=args.c,
            verify=not args.no_verify,
            cf_client_id=args.cf_client_id,
            cf_client_secret=args.cf_client_secret,
            clear_cache=args.clear_cache,
        )
        client.run_forever()

    except InvalidAuthorization as e:
        sys.stderr.write(f"[*] {str(e)}\n")
        sys.stderr.flush()
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        sys.stderr.write(f"[!] Error: {str(e)}\n")
        sys.stderr.flush()
        sys.exit(1)


if __name__ == "__main__":
    main()
