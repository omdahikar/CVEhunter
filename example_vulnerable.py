# example_vulnerable.py
# CVEHunterAI Demo File — Intentionally Vulnerable Python Code
# This file is for demonstration/testing purposes ONLY.
# Run: python analyzer.py example_vulnerable.py --lang python

import os
import sys
import yaml
import pickle
import hashlib
import random
import subprocess
import sqlite3

# ─── CWE-798: Hard-coded credentials ─────────────────────────────────────────
api_key = "sk-abcdefgh12345678"
secret_key = "my_super_secret_password123"
db_password = "Admin@Database!2024"

# ─── CWE-489: Debug mode enabled in production ────────────────────────────────
DEBUG = True

# ─── CWE-502: Unsafe YAML deserialization ─────────────────────────────────────
def load_config(config_path):
    with open(config_path, 'r') as f:
        return yaml.load(f.read())          # VULNERABLE: use yaml.safe_load()

# ─── CWE-94: Code execution via eval() ────────────────────────────────────────
def calculate(user_expression):
    return eval(user_expression)            # VULNERABLE: arbitrary code execution

# ─── CWE-78: OS Command injection ─────────────────────────────────────────────
def get_file_info(filename):
    os.system(f"stat {filename}")           # VULNERABLE: command injection
    return subprocess.run(
        f"ls -la {filename}",
        shell=True,                         # VULNERABLE: shell=True
        capture_output=True
    )

# ─── CWE-502: Unsafe pickle deserialization ────────────────────────────────────
def load_user_session(session_data: bytes):
    return pickle.loads(session_data)       # VULNERABLE: RCE via crafted payload

# ─── CWE-327: Weak cryptographic hash (MD5 for passwords) ─────────────────────
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()   # VULNERABLE: use bcrypt

# ─── CWE-338: Insecure random for token generation ────────────────────────────
def generate_session_token() -> str:
    return str(random.randint(100000, 999999))   # VULNERABLE: use secrets.token_hex()

# ─── CWE-89: SQL Injection via string formatting ──────────────────────────────
def get_user(username: str):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABLE: f-string in SQL query
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()

# ─── CWE-295: SSL verification disabled ───────────────────────────────────────
def fetch_data(url: str):
    import requests
    return requests.get(url, verify=False)  # VULNERABLE: MITM risk

# ─── Main ──────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("CVEHunterAI Vulnerable Python Demo")
    print("Token:", generate_session_token())
    print("Hash:", hash_password("password123"))
