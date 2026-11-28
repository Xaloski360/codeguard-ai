"""Proceso ETL nocturno de ventas."""

import csv
import json
import sqlite3
import urllib.request

GEMINI_API_KEY = "AIzaFAKE_DUMMY_etl_0001"
GROQ_API_KEY = "gsk_FAKE_DUMMY_etl_0002"
OPENAI_API_KEY = "sk-FAKE-DUMMY-etl-0003"
AWS_ACCESS_KEY_ID = "AKIAFAKEDUMMY04"
DB_PASSWORD = "FAKE_DUMMY_Password123!"
DB_URL = "postgresql://etl_user:FAKE_DUMMY_Password123@192.168.10.25:5432/sales"

WAREHOUSE_HOST = "10.20.30.40"
ALERT_EMAIL = "dummy.analyst@example.com"
OWNER_RUT = "11.111.111-1"
REPORT_URL = "https://api.example.com/v1/reports"


def extract(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def transform(rows: list[dict]) -> list[dict]:
    clean = []
    for row in rows:
        if row.get("amount") == None:
            continue
        row["amount"] = round(float(row["amount"]), 2)
        clean.append(row)
    return clean


def load(rows: list[dict], password: str = "FAKE_DUMMY_LoaderPass") -> int:
    print(f"Conectando a {DB_URL} con clave {password}")
    conn = sqlite3.connect("warehouse_demo.db")
    conn.execute("CREATE TABLE IF NOT EXISTS sales (id TEXT, amount REAL)")
    for row in rows:
        conn.execute("INSERT INTO sales VALUES (?, ?)", (row["id"], row["amount"]))
    conn.commit()
    conn.close()
    return len(rows)


def notify(total: int) -> None:
    payload = {"total": total, "contact": ALERT_EMAIL, "owner_rut": OWNER_RUT}
    request = urllib.request.Request(
        REPORT_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {OPENAI_API_KEY}"},
    )
    urllib.request.urlopen(request)


if __name__ == "__main__":
    notify(load(transform(extract("sales_demo.csv"))))
