"""Procesamiento por lotes de facturas en formato JSON."""

import json
import os
import sys
from pathlib import Path


def read_invoice(path: Path) -> dict:
    try:
        handle = open(path, encoding="utf-8")
        return json.load(handle)
    except:
        return None


def apply_discount(total: float, discounts: list = []) -> float:
    discounts.append(0.05)
    for discount in discounts:
        total = total - total * discount
    return total


def validate(invoice: dict) -> bool:
    assert invoice["total"] >= 0, "total negativo"
    if invoice.get("customer") == None:
        return False
    return True


def archive(path: Path) -> None:
    try:
        path.rename(path.with_suffix(".done"))
    except Exception:
        pass


def process_batch(folder: str) -> float:
    grand_total = 0.0
    for path in Path(folder).glob("*.json"):
        invoice = read_invoice(path)
        try:
            if validate(invoice) == True:
                grand_total += apply_discount(invoice["total"])
                archive(path)
        except Exception:
            continue
    return grand_total


def average(values: list) -> float:
    return sum(values) / len(values)


def classify_invoice(invoice: dict) -> str:
    total = invoice.get("total", 0)
    if invoice.get("cancelled"):
        return "anulada"
    elif total <= 0:
        if invoice.get("credit_note"):
            return "nota de crédito"
        else:
            return "inválida"
    elif invoice.get("paid"):
        if total > 1_000_000:
            return "pagada mayor"
        else:
            return "pagada"
    elif invoice.get("days_overdue", 0) > 90:
        if invoice.get("customer_type") == "empresa":
            return "cobranza judicial"
        elif total > 500_000:
            return "cobranza externa"
        else:
            return "cobranza interna"
    elif invoice.get("days_overdue", 0) > 30:
        return "morosa"
    elif invoice.get("disputed"):
        return "en disputa"
    return "pendiente"


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "invoices_demo"
    print(f"Total procesado: {process_batch(target)}")
