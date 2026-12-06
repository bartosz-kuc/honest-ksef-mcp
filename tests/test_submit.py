# SPDX-FileCopyrightText: 2026 Bartosz Kuć
# SPDX-License-Identifier: MIT
"""Offline tests for invoice submission error handling (no network)."""

import importlib.util
import sys
from pathlib import Path
from unittest import TestCase, main, mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_spec = importlib.util.spec_from_file_location("server", ROOT / "server.py")
server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(server)

INVOICE = {
    "invoice_number": "T/1", "issue_date": "2026-12-01", "created_at": "2026-12-01T10:00:00Z",
    "currency": "PLN", "system_info": "test",
    "seller": {"nip": "1111111111", "name": "S", "address_l1": "A"},
    "buyer": {"nip": "2222222222", "name": "B", "address_l1": "C"},
    "vat_summary": [{"rate": "23", "net": "1.00", "vat": "0.23"}], "total_gross": "1.23",
    "lines": [{"name": "x", "unit": "szt.", "qty": 1, "unit_net_price": "1.00", "net": "1.00", "vat_rate": "23"}],
}


class SubmitErrorHandlingTests(TestCase):
    def setUp(self):
        patches = [
            mock.patch.object(server, "_require_access_token", return_value="tok"),
            mock.patch.object(server, "_open_online_session", return_value=("SESS", b"k" * 32, b"i" * 16)),
            mock.patch.object(server, "_send_invoice", return_value="INVREF"),
            mock.patch.object(server, "_close_session", return_value=None),
            mock.patch.object(server.time, "sleep", return_value=None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_rate_limited_upo_still_returns_accepted(self):
        accepted = {"ksefNumber": "1111111111-20261201-AAAA-00", "invoiceNumber": "T/1"}
        with mock.patch.object(server, "_poll_invoice", return_value=accepted), \
             mock.patch.object(server._http, "get", side_effect=RuntimeError("KSeF HTTP 429 (rate limit)")):
            result = server._submit_invoice(INVOICE)
        self.assertEqual(result["status"], "accepted")
        self.assertEqual(result["ksefNumber"], accepted["ksefNumber"])
        self.assertIn("upo_note", result)

    def test_unconfirmed_status_says_do_not_resubmit(self):
        limited = RuntimeError("KSeF HTTP 429 (rate limit)")
        with mock.patch.object(server, "_poll_invoice", side_effect=limited), self.assertRaises(RuntimeError) as ctx:
            server._submit_invoice(INVOICE)
        msg = str(ctx.exception)
        self.assertIn("SESS", msg)
        self.assertIn("INVREF", msg)
        self.assertIn("do not resubmit", msg)

    def test_rejection_is_reported_as_is(self):
        rejected = server.InvoiceRejected("invoice rejected: 450")
        with mock.patch.object(server, "_poll_invoice", side_effect=rejected), self.assertRaises(server.InvoiceRejected):
            server._submit_invoice(INVOICE)


if __name__ == "__main__":
    main()
