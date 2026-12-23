#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate a high-entropy Bearer token and its SHA-256 hex digest for config.yaml."""

from __future__ import annotations

import argparse
import hashlib
import secrets


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or hash a gateway Bearer token.")
    parser.add_argument(
        "--token",
        help="Optional existing token to hash; if omitted, generates a fresh 256-bit URL-safe token.",
    )
    args = parser.parse_args()

    token = args.token if args.token else secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    print(f"token:        {token}")
    print(f"token_sha256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
