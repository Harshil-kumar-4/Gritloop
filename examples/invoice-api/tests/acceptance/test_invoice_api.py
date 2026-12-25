"""Locked acceptance tests for examples/invoice-api (REQ-01, REQ-02, REQ-03)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[2] / "src"
sys.path.insert(0, str(SRC_DIR))

from invoice_service import Actor, InvoiceService  # noqa: E402


class TestInvoiceApiAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = InvoiceService(
            valid_tokens={
                "tok_tenant_a": Actor(user_id="user_a", tenant_id="tenant_a"),
                "tok_tenant_b": Actor(user_id="user_b", tenant_id="tenant_b"),
            }
        )

    def test_req01_create_and_fetch_own_invoice(self) -> None:
        status, created = self.svc.create_invoice("tok_tenant_a", 2500, "USD")
        self.assertEqual(status, 201)
        self.assertEqual(created["tenant_id"], "tenant_a")
        self.assertEqual(created["amount_cents"], 2500)
        self.assertEqual(created["currency"], "USD")

        get_status, fetched = self.svc.get_invoice("tok_tenant_a", created["invoice_id"])
        self.assertEqual(get_status, 200)
        self.assertEqual(fetched["invoice_id"], created["invoice_id"])

    def test_req02_reject_invalid_amount_or_currency(self) -> None:
        for bad_amount in (0, -100, True, "100"):
            status, body = self.svc.create_invoice("tok_tenant_a", bad_amount, "USD")
            self.assertEqual(status, 400)
            self.assertIn("error", body)

        status, body = self.svc.create_invoice("tok_tenant_a", 500, "BTC")
        self.assertEqual(status, 400)
        self.assertIn("error", body)

    def test_req03_fail_closed_unauthenticated_and_cross_tenant_idor(self) -> None:
        # Unauthenticated create & read -> 401
        status, _ = self.svc.create_invoice(None, 1000, "USD")
        self.assertEqual(status, 401)
        status, _ = self.svc.create_invoice("invalid_token", 1000, "USD")
        self.assertEqual(status, 401)

        # Tenant A creates invoice; Tenant B attempts IDOR read -> 403
        create_status, created = self.svc.create_invoice("tok_tenant_a", 9900, "EUR")
        self.assertEqual(create_status, 201)

        unauth_read, _ = self.svc.get_invoice(None, created["invoice_id"])
        self.assertEqual(unauth_read, 401)

        idor_status, idor_body = self.svc.get_invoice("tok_tenant_b", created["invoice_id"])
        self.assertEqual(idor_status, 403)
        self.assertEqual(idor_body["error"], "forbidden")


if __name__ == "__main__":
    unittest.main()
