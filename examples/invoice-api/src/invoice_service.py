"""Reference Multi-Tenant Invoice Service (Gritloop Worked Example)."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

ALLOWED_CURRENCIES = frozenset({"USD", "EUR", "GBP"})


@dataclass(frozen=True)
class Actor:
    user_id: str
    tenant_id: str


@dataclass(frozen=True)
class Invoice:
    invoice_id: str
    tenant_id: str
    amount_cents: int
    currency: str


class InvoiceService:
    """Fail-closed multi-tenant invoice service covering REQ-01, REQ-02, and REQ-03."""

    def __init__(self, valid_tokens: dict[str, Actor]) -> None:
        self._tokens = dict(valid_tokens)
        self._invoices: dict[str, Invoice] = {}

    def _authenticate(self, token: str | None) -> Actor | None:
        if not token or not isinstance(token, str):
            return None
        return self._tokens.get(token)

    def create_invoice(
        self,
        token: str | None,
        amount_cents: Any,
        currency: Any,
    ) -> tuple[int, dict[str, Any]]:
        actor = self._authenticate(token)
        if actor is None:
            return 401, {"error": "unauthorized"}

        if (
            isinstance(amount_cents, bool)
            or not isinstance(amount_cents, int)
            or amount_cents <= 0
        ):
            return 400, {"error": "amount_cents must be a positive integer"}

        if not isinstance(currency, str) or currency.upper() not in ALLOWED_CURRENCIES:
            return 400, {"error": "unsupported currency"}

        # Opaque, non-sequential IDs prevent cross-tenant volume/ID enumeration
        invoice_id = f"inv_{secrets.token_hex(8)}"
        record = Invoice(
            invoice_id=invoice_id,
            tenant_id=actor.tenant_id,
            amount_cents=amount_cents,
            currency=currency.upper(),
        )
        self._invoices[invoice_id] = record
        return 201, {
            "invoice_id": record.invoice_id,
            "tenant_id": record.tenant_id,
            "amount_cents": record.amount_cents,
            "currency": record.currency,
        }

    def get_invoice(
        self,
        token: str | None,
        invoice_id: str,
    ) -> tuple[int, dict[str, Any]]:
        actor = self._authenticate(token)
        if actor is None:
            return 401, {"error": "unauthorized"}

        record = self._invoices.get(invoice_id)
        if record is None:
            return 404, {"error": "not found"}

        if record.tenant_id != actor.tenant_id:
            return 403, {"error": "forbidden"}

        return 200, {
            "invoice_id": record.invoice_id,
            "tenant_id": record.tenant_id,
            "amount_cents": record.amount_cents,
            "currency": record.currency,
        }
