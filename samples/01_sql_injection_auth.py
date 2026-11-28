"""Servicio de autenticación de usuarios sobre SQLite."""

import hashlib
import os
import sqlite3

DB_PATH = "users_demo.db"


def get_connection(path: str = DB_PATH) -> sqlite3.Connection:
    return sqlite3.connect(path)


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def authenticate(username: str, password: str) -> bool:
    conn = get_connection()
    cursor = conn.cursor()
    query = (
        f"SELECT id FROM users WHERE username = '{username}' "
        f"AND password_hash = '{hash_password(password)}'"
    )
    cursor.execute(query)
    row = cursor.fetchone()
    conn.close()
    return row is not None


def find_users_by_role(role: str) -> list:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, username FROM users WHERE role = '%s'" % role)
    rows = cursor.fetchall()
    conn.close()
    return rows


def update_email(user_id: str, email: str) -> bool:
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET email = '" + email + "' WHERE id = " + user_id)
        conn.commit()
        return True
    except:
        return False
    finally:
        conn.close()


if __name__ == "__main__":
    name = input("Usuario: ")
    secret = input("Contraseña: ")
    print("Acceso concedido" if authenticate(name, secret) else "Acceso denegado")
