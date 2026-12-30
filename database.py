import sqlite3
import os
from datetime import datetime

# Database file location
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "cyberguard.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            score INTEGER,
            reasons TEXT,
            scanned_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan(url, score, reasons):
    init_db()

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        INSERT INTO scan_history
        (url, score, reasons, scanned_at)
        VALUES (?, ?, ?, ?)
    """, (
        url,
        score,
        ", ".join(reasons),
        datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    ))

    conn.commit()
    conn.close()


def get_history():
    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    records = conn.execute(
        "SELECT * FROM scan_history ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return records