# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""ksef-mcp — MCP server for Polish KSeF (Krajowy System e-Faktur).

Wraps the KSeF v2 REST API and exposes tools over MCP stdio for querying
invoices (purchases + sales) authenticated as a given NIP.

Author: Bartosz Kuć <firma@bartosza.pl>
Repo:   https://github.com/bartosz-kuc/ksef-mcp
License: MIT
"""

import asyncio
import base64
import hashlib
import json
import os
import secrets
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7
from cryptography.x509 import load_der_x509_certificate
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

import fa3

BASE_URL = os.environ.get("KSEF_BASE_URL", "https://api.ksef.mf.gov.pl/v2")

# KSeF rate-limits the API (HTTP 429 + Retry-After; e.g. 20 metadata queries per hour).
# Short waits are retried; long ones fail fast with KSeF's own message, because an MCP
# tool call should not block for half an hour. A 429/503 means the request was not
# processed, so retrying is safe for every method, including POST.
MAX_RETRY_WAIT = int(os.environ.get("KSEF_MAX_RETRY_WAIT", "30"))
# Upper bound for search results, so a huge date range fails fast with a clear message.
MAX_RESULTS = int(os.environ.get("KSEF_MAX_RESULTS", "2000"))


class _KsefSession(requests.Session):
    def request(self, method, url, *args, **kwargs):
        for attempt in range(4):
            resp = super().request(method, url, *args, **kwargs)
            if resp.status_code not in (429, 503):
                return resp
            header = resp.headers.get("Retry-After", "")
            wait = int(header) if header.isdigit() else None
            if wait is None or wait > MAX_RETRY_WAIT or attempt == 3:
                try:
                    details = "; ".join(resp.json()["status"]["details"])
                except (ValueError, KeyError, TypeError):
                    details = resp.text[:300]
                raise RuntimeError(
                    f"KSeF HTTP {resp.status_code} (rate limit): {details} (Retry-After: {header or 'n/a'} s)")
            time.sleep(wait)
        return resp


_http = _KsefSession()

HERE = Path(__file__).parent
# Token cache is per-environment so test and production never share state.
TOKEN_PATH = Path(os.environ.get("KSEF_TOKEN_PATH", str(HERE / "token.json")))


# -----------------------------------------------------------------------------
# KSeF API client
# -----------------------------------------------------------------------------

def _get_cert(usage: str):
    """Return (public_key, publicKeyId) for the MoF cert matching `usage`.

    usage is one of the values in the cert list's `usage` array, e.g.
    "KsefTokenEncryption" (wraps the auth token) or "SymmetricKeyEncryption"
    (wraps the per-session AES key). Certs rotate, so this is fetched live.
    """
    resp = _http.get(f"{BASE_URL}/security/public-key-certificates", timeout=30)
    resp.raise_for_status()
    for cert_info in resp.json():
        if usage in cert_info["usage"]:
            der = base64.b64decode(cert_info["certificate"])
            cert = load_der_x509_certificate(der)
            return cert.public_key(), cert_info["publicKeyId"]
    raise RuntimeError(f"No {usage} public key found in cert list")


def _get_encryption_key():
    return _get_cert("KsefTokenEncryption")


def _rsa_oaep_wrap(data: bytes, public_key) -> str:
    """RSA-OAEP (MGF1-SHA256 / SHA256) wrap → base64. Used for token + AES key."""
    ciphertext = public_key.encrypt(
        data,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("ascii")


def _get_challenge():
    resp = _http.post(f"{BASE_URL}/auth/challenge", timeout=30)
    resp.raise_for_status()
    return resp.json()


def _encrypt_token(ksef_token: str, timestamp_ms: int, public_key) -> str:
    # KSeF expects "token|timestampMs" encrypted with RSA-OAEP-SHA256.
    plaintext = f"{ksef_token}|{timestamp_ms}".encode()
    ciphertext = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("ascii")


def _do_authenticate(nip: str, ksef_token: str) -> dict:
    public_key, public_key_id = _get_encryption_key()
    challenge_resp = _get_challenge()
    encrypted = _encrypt_token(ksef_token, challenge_resp["timestampMs"], public_key)

    init_resp = _http.post(
        f"{BASE_URL}/auth/ksef-token",
        json={
            "challenge": challenge_resp["challenge"],
            "contextIdentifier": {"type": "Nip", "value": nip},
            "encryptedToken": encrypted,
            "publicKeyId": public_key_id,
        },
        timeout=30,
    )
    if init_resp.status_code != 202:
        raise RuntimeError(f"auth/ksef-token failed: {init_resp.status_code} {init_resp.text}")
    init_data = init_resp.json()
    reference_number = init_data["referenceNumber"]
    operation_token = init_data["authenticationToken"]["token"]

    # Poll auth status — KSeF confirms in ~1-3 seconds normally.
    for _ in range(30):
        status_resp = _http.get(
            f"{BASE_URL}/auth/{reference_number}",
            headers={"Authorization": f"Bearer {operation_token}"},
            timeout=30,
        )
        status_resp.raise_for_status()
        status = status_resp.json()["status"]
        if status["code"] == 200:
            break
        if status["code"] >= 400:
            raise RuntimeError(f"Authentication rejected: {status}")
        time.sleep(1)
    else:
        raise RuntimeError("Authentication timed out waiting for status 200")

    redeem_resp = _http.post(
        f"{BASE_URL}/auth/token/redeem",
        headers={"Authorization": f"Bearer {operation_token}"},
        timeout=30,
    )
    redeem_resp.raise_for_status()
    tokens = redeem_resp.json()
    return {
        "nip": nip,
        "access_token": tokens["accessToken"]["token"],
        "access_expires_at": tokens["accessToken"].get("validUntil"),
        "refresh_token": tokens["refreshToken"]["token"],
        "refresh_expires_at": tokens["refreshToken"].get("validUntil"),
        "acquired_at": datetime.now(timezone.utc).isoformat(),
    }


def _load_token() -> dict | None:
    if not TOKEN_PATH.exists():
        return None
    try:
        return json.loads(TOKEN_PATH.read_text())
    except json.JSONDecodeError:
        return None


def _save_token(data: dict) -> None:
    TOKEN_PATH.write_text(json.dumps(data, indent=2))


def _refresh_access_token(tok: dict) -> dict:
    """Exchange the refresh token for a fresh access token; persist + return."""
    resp = _http.post(
        f"{BASE_URL}/auth/token/refresh",
        headers={"Authorization": f"Bearer {tok['refresh_token']}"},
        timeout=30,
    )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Token refresh failed ({resp.status_code}). Re-run bootstrap (authorize_ksef.py). {resp.text[:200]}"
        )
    at = resp.json()["accessToken"]
    tok["access_token"] = at["token"]
    tok["access_expires_at"] = at.get("validUntil")
    _save_token(tok)
    return tok


def _access_expired(tok: dict, skew_seconds: int = 60) -> bool:
    exp = tok.get("access_expires_at")
    if not exp:
        return True
    try:
        dt = datetime.fromisoformat(exp.replace("Z", "+00:00"))
    except ValueError:
        return True
    return datetime.now(timezone.utc).timestamp() >= dt.timestamp() - skew_seconds


def _require_access_token() -> str:
    tok = _load_token()
    if not tok or not tok.get("access_token"):
        raise RuntimeError(
            "Not authenticated. Run the bootstrap (authorize_ksef.py via `op run`) "
            "or the `authenticate` tool first."
        )
    if _access_expired(tok):
        if tok.get("refresh_token"):
            tok = _refresh_access_token(tok)
        else:
            raise RuntimeError("Access token expired and no refresh token saved. Re-authenticate.")
    return tok["access_token"]


def _query_window(access_token: str, subject_type: str, win_from: date, win_to: date,
                  date_type: str, seller_nip: str | None) -> list[dict]:
    invoices = []
    page_offset = 0
    while True:
        body: dict[str, Any] = {
            "subjectType": subject_type,
            "dateRange": {
                "dateType": date_type,
                # KSeF expects full ISO-8601 datetime (date-only 400s on prod).
                "from": f"{win_from.isoformat()}T00:00:00+00:00",
                "to": f"{win_to.isoformat()}T23:59:59+00:00",
            },
        }
        if seller_nip:
            body["sellerNip"] = seller_nip
        resp = _http.post(
            f"{BASE_URL}/invoices/query/metadata",
            headers={"Authorization": f"Bearer {access_token}"},
            params={"pageOffset": page_offset, "pageSize": 250, "sortOrder": "Asc"},
            json=body,
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        invoices.extend(data.get("invoices", []))
        if not data.get("hasMore"):
            break
        if len(invoices) >= MAX_RESULTS:
            raise RuntimeError(_too_many())
        page_offset += 1
    return invoices


def _too_many() -> str:
    return (f"More than {MAX_RESULTS} invoices match this query. Narrow the date range, "
            "filter by seller_nip, or raise KSEF_MAX_RESULTS.")


def _query_invoices(access_token: str, subject_type: str, date_from: date, date_to: date,
                    date_type: str = "Issue", seller_nip: str | None = None) -> list[dict]:
    # KSeF caps a single query's dateRange at 3 months, so split into <=80-day windows.
    invoices: list[dict] = []
    win_from = date_from
    while win_from <= date_to:
        win_to = min(win_from + timedelta(days=80), date_to)
        invoices.extend(_query_window(access_token, subject_type, win_from, win_to, date_type, seller_nip))
        if len(invoices) > MAX_RESULTS:
            raise RuntimeError(_too_many())
        win_from = win_to + timedelta(days=1)
    return invoices


# -----------------------------------------------------------------------------
# Invoice submission — interactive ("online") session
# -----------------------------------------------------------------------------

FORM_CODE_FA3 = {"systemCode": "FA (3)", "schemaVersion": "1-0E", "value": "FA"}
UPO_DIR = Path(os.environ.get("KSEF_UPO_DIR", str(HERE / "upos")))


def _aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def _open_online_session(access_token: str) -> tuple[str, bytes, bytes]:
    """Open an online FA(3) session. Returns (session_ref, aes_key, iv).

    One AES-256 key + 16-byte IV per session; the invoice payload is encrypted
    with them (AES-256-CBC/PKCS7, IV *not* prepended — the session IV is used).
    """
    public_key, public_key_id = _get_cert("SymmetricKeyEncryption")
    aes_key = secrets.token_bytes(32)
    iv = secrets.token_bytes(16)
    body = {
        "formCode": FORM_CODE_FA3,
        "encryption": {
            "encryptedSymmetricKey": _rsa_oaep_wrap(aes_key, public_key),
            "initializationVector": base64.b64encode(iv).decode("ascii"),
            "publicKeyId": public_key_id,
        },
    }
    resp = _http.post(
        f"{BASE_URL}/sessions/online",
        headers={"Authorization": f"Bearer {access_token}"},
        json=body, timeout=30,
    )
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"open session failed: {resp.status_code} {resp.text[:300]}")
    return resp.json()["referenceNumber"], aes_key, iv


def _send_invoice(access_token: str, session_ref: str, xml_bytes: bytes,
                  aes_key: bytes, iv: bytes) -> str:
    encrypted = _aes_cbc_encrypt(xml_bytes, aes_key, iv)
    body = {
        "invoiceHash": base64.b64encode(hashlib.sha256(xml_bytes).digest()).decode("ascii"),
        "invoiceSize": len(xml_bytes),
        "encryptedInvoiceHash": base64.b64encode(hashlib.sha256(encrypted).digest()).decode("ascii"),
        "encryptedInvoiceSize": len(encrypted),
        "encryptedInvoiceContent": base64.b64encode(encrypted).decode("ascii"),
        "offlineMode": False,
    }
    resp = _http.post(
        f"{BASE_URL}/sessions/online/{session_ref}/invoices",
        headers={"Authorization": f"Bearer {access_token}"},
        json=body, timeout=30,
    )
    if resp.status_code not in (200, 201, 202):
        raise RuntimeError(f"send invoice failed: {resp.status_code} {resp.text[:300]}")
    return resp.json()["referenceNumber"]


class InvoiceRejected(RuntimeError):
    """KSeF processed the invoice and rejected it (definitive, safe to fix and resend)."""


def _poll_invoice(access_token: str, session_ref: str, invoice_ref: str,
                  attempts: int = 40, delay: int = 2) -> dict:
    for _ in range(attempts):
        resp = _http.get(
            f"{BASE_URL}/sessions/{session_ref}/invoices",
            headers={"Authorization": f"Bearer {access_token}"},
            params={"pageSize": 100}, timeout=30,
        )
        resp.raise_for_status()
        for inv in resp.json().get("invoices", []):
            if inv.get("referenceNumber") == invoice_ref:
                st = inv.get("status", {}) or {}
                code = st.get("code")
                if code == 200 and inv.get("ksefNumber"):
                    return inv
                if code is not None and code >= 400:
                    raise InvoiceRejected(f"invoice rejected: {st}")
        time.sleep(delay)
    raise RuntimeError("timed out waiting for invoice acceptance")


def _close_session(access_token: str, session_ref: str) -> None:
    _http.post(
        f"{BASE_URL}/sessions/online/{session_ref}/close",
        headers={"Authorization": f"Bearer {access_token}"}, timeout=30,
    )


def _fetch_invoice_upo(access_token: str, session_ref: str, ksef_number: str,
                       attempts: int = 20, delay: int = 3) -> bytes | None:
    """After close, the invoice UPO (XAdES-signed XML) becomes available."""
    url = f"{BASE_URL}/sessions/{session_ref}/invoices/ksef/{ksef_number}/upo"
    for _ in range(attempts):
        try:
            resp = _http.get(url, headers={"Authorization": f"Bearer {access_token}"}, timeout=30)
        except (RuntimeError, requests.RequestException):
            resp = None  # the invoice is already accepted; a missing UPO must not turn into an error
        if resp is not None and resp.status_code == 200 and resp.content:
            return resp.content
        time.sleep(delay)
    return None


def _submit_invoice(invoice: dict, want_upo: bool = True) -> dict:
    xml_bytes = fa3.build_invoice_xml(invoice)
    access_token = _require_access_token()
    session_ref, aes_key, iv = _open_online_session(access_token)
    invoice_ref = None
    try:
        invoice_ref = _send_invoice(access_token, session_ref, xml_bytes, aes_key, iv)
        try:
            accepted = _poll_invoice(access_token, session_ref, invoice_ref)
        except InvoiceRejected:
            raise
        except Exception as e:
            raise RuntimeError(
                f"The invoice was sent (sessionReferenceNumber={session_ref}, "
                f"invoiceReferenceNumber={invoice_ref}) but its status could not be confirmed: {e}. "
                "It may still be accepted. Check with search_sales before sending it again; "
                "do not resubmit blindly."
            ) from e
    finally:
        try:
            _close_session(access_token, session_ref)
        except Exception:  # noqa: BLE001, S110 — closing is best effort; the invoice result matters more
            pass

    ksef_number = accepted.get("ksefNumber")
    result = {
        "status": "accepted",
        "ksefNumber": ksef_number,
        "invoiceNumber": accepted.get("invoiceNumber"),
        "acquisitionDate": accepted.get("acquisitionDate"),
        "sessionReferenceNumber": session_ref,
        "invoiceReferenceNumber": invoice_ref,
        "base_url": BASE_URL,
    }
    if want_upo and ksef_number:
        upo = _fetch_invoice_upo(access_token, session_ref, ksef_number)
        if upo:
            UPO_DIR.mkdir(parents=True, exist_ok=True)
            path = UPO_DIR / f"UPO_{ksef_number.replace('/', '_')}.xml"
            path.write_bytes(upo)
            result["upo_saved_to"] = str(path)
        else:
            result["upo_note"] = "UPO not ready yet; fetch later with ksefNumber."
    return result


# -----------------------------------------------------------------------------
# MCP server
# -----------------------------------------------------------------------------

server = Server(os.environ.get("KSEF_SERVER_NAME", "ksef"))


async def _list_tools() -> list[Tool]:
    return [
        Tool(
            name="authenticate",
            description=(
                "Authenticate to KSeF with a NIP and a KSeF token (generated in the "
                "e-Faktura app). Saves access + refresh tokens locally in token.json. "
                "Run this once; subsequent tool calls reuse the saved access token."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "nip": {"type": "string", "description": "10-digit Polish NIP"},
                    "ksef_token": {"type": "string", "description": "Full token string from e-Faktura, format 'refnum|nip-XXXX|hexsecret'"},
                },
                "required": ["nip", "ksef_token"],
            },
        ),
        Tool(
            name="check_auth",
            description="Check whether we have a saved authentication token and its metadata.",
            inputSchema={"type": "object", "properties": {}},
        ),
        Tool(
            name="search_purchases",
            description=(
                "Search invoices where the authenticated NIP is the buyer (Subject2). "
                "Filters: date range (issue date by default), optional seller NIP. "
                "Returns metadata only (ksefNumber, dates, parties, net/gross amounts)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "date_from": {"type": "string", "description": "YYYY-MM-DD"},
                    "date_to": {"type": "string", "description": "YYYY-MM-DD"},
                    "seller_nip": {"type": "string", "description": "Optional filter"},
                    "date_type": {"type": "string", "enum": ["Issue", "Invoicing", "PermanentStorage"], "default": "Issue"},
                },
                "required": ["date_from", "date_to"],
            },
        ),
        Tool(
            name="search_sales",
            description=(
                "Search invoices where the authenticated NIP is the seller (Subject1). "
                "Same filters as search_purchases."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "date_from": {"type": "string", "description": "YYYY-MM-DD"},
                    "date_to": {"type": "string", "description": "YYYY-MM-DD"},
                    "date_type": {"type": "string", "enum": ["Issue", "Invoicing", "PermanentStorage"], "default": "Issue"},
                },
                "required": ["date_from", "date_to"],
            },
        ),
        Tool(
            name="submit_invoice",
            description=(
                "Issue a structured FA(3) VAT invoice to KSeF (interactive online session). "
                "Builds the XML, encrypts it, submits, waits for acceptance, and returns the "
                "assigned KSeF number + saves the UPO. Set dry_run=true to only build and return "
                "the FA(3) XML WITHOUT sending (use this to review before committing — a sent "
                "production invoice can only be corrected with a faktura korygująca). "
                "Amounts are strings/numbers; for gross-anchored invoices pass explicit vat_summary."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "dry_run": {"type": "boolean", "default": False,
                                "description": "If true, return the FA(3) XML without submitting."},
                    "invoice": {
                        "type": "object",
                        "properties": {
                            "invoice_number": {"type": "string"},
                            "issue_date": {"type": "string", "description": "P_1, YYYY-MM-DD"},
                            "sale_date": {"type": "string", "description": "P_6, YYYY-MM-DD (data wykonania/dostawy)"},
                            "issue_place": {"type": "string"},
                            "created_at": {"type": "string", "description": "DataWytworzeniaFa, ISO-8601 with TZ"},
                            "currency": {"type": "string", "default": "PLN"},
                            "system_info": {"type": "string"},
                            "seller": {"type": "object", "description": "nip, name, address_l1, address_l2?, country?, email?, phone?"},
                            "buyer": {"type": "object", "description": "nip? (or vat_ue+vat_ue_country), name, address_l1?, ..."},
                            "lines": {"type": "array", "items": {"type": "object"},
                                      "description": "[{name, unit, qty, unit_net_price, net?, vat_rate}]"},
                            "vat_summary": {"type": "array", "items": {"type": "object"},
                                            "description": "[{rate, net, vat}] — overrides per-line derivation (gross-anchored)"},
                            "total_gross": {"description": "P_15; else derived from vat_summary"},
                            "payment": {"type": "object",
                                        "description": "Optional Platnosc block: {due_date YYYY-MM-DD, form (6=przelew), account (NRB), bank_name}"},
                        },
                        "required": ["invoice_number", "issue_date", "created_at", "seller", "buyer", "lines"],
                    },
                },
                "required": ["invoice"],
            },
        ),
    ]


async def _call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    if name == "authenticate":
        nip = arguments.get("nip") or os.environ.get("KSEF_NIP")
        ksef_token = arguments.get("ksef_token") or os.environ.get("KSEF_TOKEN")
        if not nip or not ksef_token:
            raise RuntimeError(
                "Provide nip + ksef_token, or set KSEF_NIP / KSEF_TOKEN in the environment "
                "(preferred: launch via `op run` so the token is injected from 1Password)."
            )
        result = _do_authenticate(nip, ksef_token)
        _save_token(result)
        # Do not echo tokens back — they are secrets.
        return [TextContent(type="text", text=json.dumps({
            "status": "authenticated",
            "nip": result["nip"],
            "access_expires_at": result["access_expires_at"],
            "refresh_expires_at": result["refresh_expires_at"],
            "token_saved_to": str(TOKEN_PATH),
        }, indent=2))]

    if name == "check_auth":
        tok = _load_token()
        if not tok:
            return [TextContent(type="text", text=json.dumps({"authenticated": False}))]
        return [TextContent(type="text", text=json.dumps({
            "authenticated": True,
            "nip": tok.get("nip"),
            "access_expires_at": tok.get("access_expires_at"),
            "refresh_expires_at": tok.get("refresh_expires_at"),
            "acquired_at": tok.get("acquired_at"),
        }, indent=2))]

    if name == "search_purchases":
        access_token = _require_access_token()
        invoices = _query_invoices(
            access_token, "Subject2",
            date.fromisoformat(arguments["date_from"]),
            date.fromisoformat(arguments["date_to"]),
            date_type=arguments.get("date_type", "Issue"),
            seller_nip=arguments.get("seller_nip"),
        )
        return [TextContent(type="text", text=json.dumps(invoices, ensure_ascii=False, indent=2))]

    if name == "search_sales":
        access_token = _require_access_token()
        invoices = _query_invoices(
            access_token, "Subject1",
            date.fromisoformat(arguments["date_from"]),
            date.fromisoformat(arguments["date_to"]),
            date_type=arguments.get("date_type", "Issue"),
        )
        return [TextContent(type="text", text=json.dumps(invoices, ensure_ascii=False, indent=2))]

    if name == "submit_invoice":
        invoice = arguments["invoice"]
        if arguments.get("dry_run"):
            xml = fa3.build_invoice_xml(invoice).decode("utf-8")
            return [TextContent(type="text", text=xml)]
        result = _submit_invoice(invoice)
        return [TextContent(type="text", text=json.dumps(result, ensure_ascii=False, indent=2))]

    raise ValueError(f"Unknown tool: {name}")


async def on_list_tools(ctx, params) -> ListToolsResult:
    return ListToolsResult(tools=await _list_tools())


async def on_call_tool(ctx, params) -> CallToolResult:
    try:
        content = await _call_tool(params.name, params.arguments or {})
    except Exception as e:  # noqa: BLE001 — report tool errors to the client instead of failing the request
        return CallToolResult(content=[TextContent(type="text", text=f"Error: {e}")], isError=True)
    return CallToolResult(content=content)


server.add_request_handler("tools/list", types.PaginatedRequestParams, on_list_tools)
server.add_request_handler("tools/call", types.CallToolRequestParams, on_call_tool)


async def main():
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def sync_main():
    """Sync entry point for console script."""
    asyncio.run(main())


if __name__ == "__main__":
    sync_main()
