#!/usr/bin/env python
# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""Bootstrap KSeF auth on the TEST/DEMO env via a XAdES self-signed certificate.

The integration environment has no web login and no token UI — you authenticate
straight to the API with a XAdES-signed AuthTokenRequest, and it accepts a
self-generated cert. This mints the cert, signs the request, and caches the
resulting access/refresh tokens (same token.json the MCP server reads).

    KSEF_BASE_URL=https://api-test.ksef.mf.gov.pl/v2 \
    KSEF_TOKEN_PATH=/abs/ksef-mcp/token.test.json \
    ./venv/bin/python authorize_ksef_xades.py

Refuses to run against production — there you use a real qualified signature or
a Profil-Zaufany-minted KSeF token, never a self-signed cert.
"""

import json
import os
import sys
import time
from datetime import datetime, timezone

import requests

import ksef_xades as kx
import server


def main() -> None:
    if not any(h in server.BASE_URL for h in ("api-test", "api-demo")):
        sys.exit(f"refusing: XAdES self-signed auth is test/demo only (base={server.BASE_URL}).")
    nip = os.environ.get("KSEF_NIP")
    if not nip:
        sys.exit("error: set KSEF_NIP (the NIP to authenticate as on the test/demo environment).")

    cert_path = os.environ.get("KSEF_CERT_PATH", str(server.HERE / "test-cert.pem"))
    key_path = os.environ.get("KSEF_KEY_PATH", str(server.HERE / "test-key.pem"))
    cert, key = kx.make_self_signed_cert(nip, "Test", "User", "Test User")
    kx.save_cert(cert, key, cert_path, key_path)

    challenge = server._get_challenge()["challenge"]
    signed_xml = kx.sign_auth_request(kx.build_auth_token_request(challenge, nip), cert, key)

    resp = requests.post(
        f"{server.BASE_URL}/auth/xades-signature",
        params={"verifyCertificateChain": "false"},
        data=signed_xml,
        headers={"Content-Type": "application/xml"},
        timeout=30,
    )
    if resp.status_code != 202:
        sys.exit(f"xades-signature failed: {resp.status_code} {resp.text[:500]}")
    init = resp.json()
    ref = init["referenceNumber"]
    op_token = init["authenticationToken"]["token"]

    for _ in range(30):
        s = requests.get(f"{server.BASE_URL}/auth/{ref}",
                         headers={"Authorization": f"Bearer {op_token}"}, timeout=30)
        s.raise_for_status()
        status = s.json()["status"]
        if status["code"] == 200:
            break
        if status["code"] >= 400:
            sys.exit(f"auth rejected: {status}")
        time.sleep(1)
    else:
        sys.exit("auth timed out waiting for status 200")

    r = requests.post(f"{server.BASE_URL}/auth/token/redeem",
                      headers={"Authorization": f"Bearer {op_token}"}, timeout=30)
    r.raise_for_status()
    t = r.json()
    data = {
        "nip": nip,
        "access_token": t["accessToken"]["token"],
        "access_expires_at": t["accessToken"].get("validUntil"),
        "refresh_token": t["refreshToken"]["token"],
        "refresh_expires_at": t["refreshToken"].get("validUntil"),
        "acquired_at": datetime.now(timezone.utc).isoformat(),
        "auth_method": "xades-selfsigned",
    }
    server._save_token(data)
    try:
        os.chmod(server.TOKEN_PATH, 0o600)
    except OSError:
        pass  # best effort: some filesystems (e.g. Windows) ignore POSIX modes
    print(json.dumps({
        "status": "authenticated",
        "environment_base_url": server.BASE_URL,
        "nip": nip,
        "access_expires_at": data["access_expires_at"],
        "refresh_expires_at": data["refresh_expires_at"],
        "token_cache": str(server.TOKEN_PATH),
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
