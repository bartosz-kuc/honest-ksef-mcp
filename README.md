# honest-ksef-mcp

MCP server for Polish KSeF (Krajowy System e-Faktur). Query the mandatory Polish e-invoicing system from Claude Code, Claude Desktop, or any MCP-compatible AI client.

## Why this exists

**KSeF is becoming mandatory for all VAT payers in Poland.** Every JDG owner, accountant, and business will need to interact with it — searching invoices, downloading them, reconciling with accounting.

This server runs on your machine, authenticates directly to the Ministry of Finance API with your KSeF token, and stores nothing anywhere except in local files next to the server code. The code is small enough to read before you trust it with your tax data.

Part of the [honest-mcp family](https://github.com/bartosz-kuc?tab=repositories) of small, auditable, local-first MCP servers.

**Data flow:** `You ↔ this server (on your machine) ↔ api.ksef.mf.gov.pl`. No third party. No hosted service.

## Features (v0.2)

Tools exposed over MCP:

- `authenticate` — auth with your NIP + KSeF token (or via `KSEF_NIP`/`KSEF_TOKEN` env, injected from a password manager); saves access + refresh tokens locally
- `check_auth` — check whether we're authenticated and when the token expires
- `search_purchases` — invoices where you are the buyer (Subject2), with date range + optional seller NIP filter
- `search_sales` — invoices where you are the seller (Subject1), with date range
- `submit_invoice` — **issue an FA(3) structured invoice** via an interactive online session (AES-256-CBC payload, RSA-OAEP key wrap), wait for acceptance, return the assigned KSeF number and save the UPO. Supports `dry_run` to build + return the XML without sending.

Under the hood: access tokens **auto-refresh** via the refresh token; the FA(3) XML is built locally (stdlib only) and validated against the official XSD (see `schemas/`).

KSeF rate-limits the API (for example 20 invoice-metadata queries per hour). Waits of up to `KSEF_MAX_RETRY_WAIT` seconds (default 30) are retried; longer ones return KSeF's message with the time to wait. Searches stop with a clear error above `KSEF_MAX_RESULTS` invoices (default 2000), so narrow the date range or filter by seller NIP.

Planned:
- `get_invoice_xml` / `download_invoice_pdf`
- correction invoices (KOR), batch sessions
- `Certyfikat KSeF` authentication (an alternative to tokens)

## Requirements

- Python 3.10+
- A Polish NIP (business tax id) with KSeF access
- A KSeF token generated in the official Ministry of Finance **e-Faktura** application (or Krajowy System e-Faktur portal)

## Setup

### 1. Clone + install

```bash
git clone https://github.com/bartosz-kuc/honest-ksef-mcp.git
cd honest-ksef-mcp
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

### 2. Generate a KSeF token (KSeF 2.0)

1. Log in to the **Aplikacja Podatnika KSeF** for your NIP:
   - Production: https://ap.ksef.mf.gov.pl  ·  Test: https://ksef-test.mf.gov.pl  ·  Demo: https://ksef-demo.mf.gov.pl
   - Authenticate as the taxpayer/owner with **Profil Zaufany**, a **qualified signature**, or a **qualified seal**.
2. Open **Certyfikaty i uprawnienia → Tokeny → Generuj token**.
3. Give it a name and select the permission scope. To **issue** invoices the token needs **`InvoiceWrite` / "Wystawianie faktur"** (add read/manage scopes if you also want to query).
4. Confirm/sign the operation. **Copy the token string immediately — it is shown only once.**

Tokens are environment-specific: a token minted on the **test** app works only against `api-test`, a **production** token only against `api.ksef`. Generate one per environment you use, and store each in your password manager (see below).

> **Tokens vs certificates:** the current regulation on using KSeF (Dz.U. 2025 poz. 1815, § 13 ust. 1 pkt 1) allows token authentication until 31 December 2026. The Ministry of Finance has since announced that tokens will stay available with no end date, in parallel with KSeF certificates, and that the regulation will be amended ([FAQ](https://ksef.podatki.gov.pl/pytania-i-odpowiedzi-ksef-20/), question 39; [Certyfikaty KSeF](https://ksef.podatki.gov.pl/informacje-ogolne-ksef-20/certyfikaty-ksef/)). As of 2026-12-06 that amendment has not been published. This client uses token auth; check the current status before relying on it in 2027.

Store each token in your password manager rather than in a plain file. With the **1Password CLI** (`op`), the recommended layout uses one item per environment and an env-file of `op://` references, for example `.env.ksef-test` (git-ignored; it holds references, not secrets):

```bash
KSEF_NIP=1111111111
KSEF_TOKEN=op://<vault>/ksef-token-test/credential
KSEF_BASE_URL=https://api-test.ksef.mf.gov.pl/v2
KSEF_TOKEN_PATH=/abs/path/honest-ksef-mcp/token.test.json
```

Create the item:

```bash
# create the item, paste the token into the "credential" field (GUI or CLI):
op item create --category "API Credential" --vault <vault> \
  --title ksef-token-test credential="<PASTE_TEST_TOKEN>"
```

### 3. Register with your MCP client

Register one server per environment, each pointing at the same `server.py` with a different `KSEF_BASE_URL` and its own token cache — so you can never hit production when you meant test.

```json
{
  "mcpServers": {
    "ksef_test": {
      "command": "/abs/path/honest-ksef-mcp/venv/bin/python",
      "args": ["/abs/path/honest-ksef-mcp/server.py"],
      "env": {
        "KSEF_BASE_URL": "https://api-test.ksef.mf.gov.pl/v2",
        "KSEF_TOKEN_PATH": "/abs/path/honest-ksef-mcp/token.test.json",
        "KSEF_UPO_DIR": "/abs/path/honest-ksef-mcp/upos/test",
        "KSEF_SERVER_NAME": "ksef-test"
      }
    },
    "ksef_prod": {
      "command": "/abs/path/honest-ksef-mcp/venv/bin/python",
      "args": ["/abs/path/honest-ksef-mcp/server.py"],
      "env": {
        "KSEF_BASE_URL": "https://api.ksef.mf.gov.pl/v2",
        "KSEF_TOKEN_PATH": "/abs/path/honest-ksef-mcp/token.prod.json",
        "KSEF_UPO_DIR": "/abs/path/honest-ksef-mcp/upos/prod",
        "KSEF_SERVER_NAME": "ksef-prod"
      }
    }
  }
}
```

Restart the client. Tools appear as `mcp__ksef_test__submit_invoice`, `mcp__ksef_prod__search_sales`, etc.

### 4. First-time authentication (bootstrap)

Run the bootstrap once per environment. Launch it under `op run` so the KSeF token is injected from 1Password in-memory and never touches disk or shell history:

```bash
op run --env-file .env.ksef-test -- ./venv/bin/python authorize_ksef.py
op run --env-file .env.ksef-prod -- ./venv/bin/python authorize_ksef.py
```

This performs the challenge → RSA-OAEP encrypt → redeem handshake and writes `token.{test,prod}.json` (access + refresh tokens, `chmod 600`). The MCP server then reuses that cache and **auto-refreshes** the access token via the refresh token — you only re-run the bootstrap when the refresh token itself expires (up to 7 days).

### Trying it on the KSeF test environment

The test environment (`https://api-test.ksef.mf.gov.pl/v2`) has no web login, so `authorize_ksef_xades.py` signs the auth request with a self-signed certificate it generates. That works only on test/demo, and the script refuses to run against production. It needs the dev extras:

```bash
./venv/bin/pip install -r requirements-dev.txt
KSEF_NIP=1111111111 KSEF_BASE_URL=https://api-test.ksef.mf.gov.pl/v2 \
  KSEF_TOKEN_PATH=/abs/path/honest-ksef-mcp/token.test.json \
  ./venv/bin/python authorize_ksef_xades.py
```

Use a test NIP you control or a well-known synthetic one; invoices sent there are visible to anyone testing with the same NIP. `validate_fa3.py` checks a sample FA(3) invoice against the official XSD offline.

### 5. Issuing an invoice (FA(3))

Always `dry_run` first and eyeball the XML, then submit — **on the test environment before production**. A production invoice, once accepted, gets a KSeF number and UPO and can only be undone with a *faktura korygująca*.

```jsonc
// submit_invoice arguments
{
  "dry_run": true,                 // build + return XML only; set false to send
  "invoice": {
    "invoice_number": "FV/2026/08/001",
    "issue_date": "2026-08-24",     // P_1
    "sale_date": "2026-08-24",      // P_6 (optional)
    "created_at": "2026-08-24T10:00:00Z",
    "currency": "PLN",
    "system_info": "honest-ksef-mcp",
    "seller": { "nip": "…", "name": "…", "address_l1": "…" },
    "buyer":  { "nip": "…", "name": "…", "address_l1": "…" },
    "lines":  [ { "name": "…", "unit": "usł.", "qty": 1,
                  "unit_net_price": "1000.00", "net": "1000.00", "vat_rate": "23" } ],
    "vat_summary": [ { "rate": "23", "net": "1000.00", "vat": "230.00" } ],
    "total_gross": "1230.00"
  }
}
```

For a gross-anchored invoice (the contract states a round *brutto*), pass an explicit `vat_summary` so VAT is derived as `gross − net` rather than `net × rate`.

## Example usage (from an AI client)

> "Show me all my purchase invoices from October 2026."

The AI calls `search_purchases` with date_from=2026-10-01, date_to=2026-10-31 — you get back a JSON list of invoices with ksefNumber, seller, buyer, dates, net/gross amounts, currency.

> "How much did I spend at Orange this quarter?"

The AI calls `search_purchases` with date range + seller_nip filter and sums the amounts.

## Data flow (in detail)

```
Your AI client (Claude Code / Claude Desktop)
         ↕  MCP protocol over stdio (local process pipe)
This server (Python, on your machine)
         ↕  HTTPS to api.ksef.mf.gov.pl
Ministry of Finance KSeF API
```

The `token.{test,prod}.json` caches (access + refresh tokens) stay on your disk. They are `.gitignore`d.

## Security notes

- **Your KSeF token is a secret.** Anyone with it can query and (with `InvoiceWrite`) issue invoices under your NIP. Treat it like a password — keep it in a password manager and inject it via `op run`, never in a plain `.env` or in an AI chat.
- **Token storage:** the derived access/refresh tokens are cached in `token.{env}.json` (`chmod 600`) next to the server; the long-lived seed token lives only in your password manager.
- **Auto-refresh:** access tokens expire after ~60 minutes and are refreshed automatically via the refresh token (valid up to 7 days). Re-run the bootstrap only when the refresh token expires.
- **Test first.** Point at `https://api-test.ksef.mf.gov.pl/v2` and validate the full flow before ever issuing to production — a wrong production invoice can only be corrected with a *faktura korygująca*.

## Author

**Bartosz Kuć** — Warsaw-based developer, JDG owner running [skanfirmy.pl](https://skanfirmy.pl).

- GitHub: https://github.com/bartosz-kuc

- Email: firma@bartosza.pl

## License

MIT — see [LICENSE](LICENSE). The XSD files in `schemas/` are published by the Polish Ministry of Finance and are included unchanged for local validation; they are not covered by the MIT licence.

## Contributing

Issues and PRs welcome. Especially:
- `Certyfikat KSeF` authentication
- Invoice XML / PDF download
- Correction invoices (KOR) and batch sessions
- Better error handling for common KSeF error codes
- Test env fixtures for CI
