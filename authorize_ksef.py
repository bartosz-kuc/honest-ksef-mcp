#!/usr/bin/env python
# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""Bootstrap KSeF authentication.

Exchanges the long-lived KSeF *token* (generated in the Aplikacja Podatnika)
for short-lived access + refresh tokens and caches them to KSEF_TOKEN_PATH.
The MCP server then uses that cache (auto-refreshing) — the seed token is only
ever needed here, and is injected from 1Password via `op run`, so it never
lands on disk, in the shell history, or in any chat transcript.

Usage (per environment):

    op run --env-file .env.ksef-test -- ./venv/bin/python authorize_ksef.py
    op run --env-file .env.ksef-prod -- ./venv/bin/python authorize_ksef.py

Required env:  KSEF_NIP, KSEF_TOKEN
Optional env:  KSEF_BASE_URL (default production), KSEF_TOKEN_PATH (default token.json)
"""

import json
import os
import sys

import server  # reuses the same client; BASE_URL/TOKEN_PATH come from env at import


def main() -> None:
    nip = os.environ.get("KSEF_NIP")
    token = os.environ.get("KSEF_TOKEN")
    if not nip or not token:
        sys.exit("error: set KSEF_NIP and KSEF_TOKEN (inject KSEF_TOKEN via `op run`).")
    if token.startswith("op://"):
        sys.exit("error: KSEF_TOKEN is still an op:// reference — run this under `op run`.")

    data = server._do_authenticate(nip, token)
    server._save_token(data)
    try:
        os.chmod(server.TOKEN_PATH, 0o600)
    except OSError:
        pass  # best effort: some filesystems (e.g. Windows) ignore POSIX modes
    print(json.dumps({
        "status": "authenticated",
        "environment_base_url": server.BASE_URL,
        "nip": data["nip"],
        "access_expires_at": data["access_expires_at"],
        "refresh_expires_at": data["refresh_expires_at"],
        "token_cache": str(server.TOKEN_PATH),
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
