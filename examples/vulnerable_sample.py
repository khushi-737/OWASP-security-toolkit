"""Deliberately vulnerable sample for demonstrating the SAST scanner.

DO NOT use this code anywhere real. Run:
    python3 sast/sast_scanner.py examples/
to see the findings it produces.
"""

import hashlib
import os
import pickle
import random
import sqlite3

API_KEY = "sk-live-hardcoded-example-key"  # SAST001 hardcoded secret


def get_user(conn: sqlite3.Connection, user_id: str):
    # SAST002 SQL injection via string formatting
    return conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchall()


def ping(host: str) -> None:
    os.system("ping -c 1 " + host)  # SAST003 command injection


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()  # SAST006 weak hash


def load_session(data: bytes):
    return pickle.loads(data)  # SAST008 insecure deserialisation


def make_otp() -> int:
    return random.randint(100000, 999999)  # SAST011 non-crypto random
