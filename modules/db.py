import os
import sqlite3
from datetime import datetime, timedelta

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "data", "toolkit.db")
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def get_connection():
    return sqlite3.connect(DB_PATH)


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            source TEXT,
            severity TEXT,
            details TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            reason TEXT,
            blocked_at TEXT,
            expires_at TEXT,
            active INTEGER DEFAULT 1
        )
    """)
    conn.commit()
    conn.close()


def add_alert(source, severity, details):
    conn = get_connection()
    conn.execute(
        "INSERT INTO alerts (time, source, severity, details) VALUES (?, ?, ?, ?)",
        (datetime.now().strftime(TIME_FORMAT), source, severity, details),
    )
    conn.commit()
    conn.close()

    if source in ("IDS", "Honeypot", "Firewall"):
        try:
            from modules.notify import desktop_notify
            desktop_notify(source, severity, details)
        except Exception:
            pass


def get_alerts(limit=50):
    conn = get_connection()
    rows = conn.execute(
        "SELECT time, source, severity, details FROM alerts ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    return rows


def get_alerts_after(last_id, limit=20):
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, time, source, severity, details FROM alerts WHERE id > ? ORDER BY id ASC LIMIT ?",
        (last_id, limit),
    ).fetchall()
    conn.close()
    return rows


def get_latest_alert_id():
    conn = get_connection()
    row = conn.execute("SELECT MAX(id) FROM alerts").fetchone()
    conn.close()
    return row[0] or 0


def count_by_source():
    conn = get_connection()
    rows = conn.execute("SELECT source, COUNT(*) FROM alerts GROUP BY source").fetchall()
    conn.close()
    return rows


def count_by_severity():
    conn = get_connection()
    rows = conn.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall()
    conn.close()
    return rows


def clear_alerts():
    conn = get_connection()
    conn.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()


def add_block(ip, reason, minutes):
    now = datetime.now()
    expires = now + timedelta(minutes=minutes)
    conn = get_connection()
    conn.execute(
        "INSERT INTO blocked_ips (ip, reason, blocked_at, expires_at, active) VALUES (?, ?, ?, ?, 1)",
        (ip, reason, now.strftime(TIME_FORMAT), expires.strftime(TIME_FORMAT)),
    )
    conn.commit()
    conn.close()


def is_blocked(ip):
    conn = get_connection()
    row = conn.execute(
        "SELECT 1 FROM blocked_ips WHERE ip = ? AND active = 1 LIMIT 1", (ip,)
    ).fetchone()
    conn.close()
    return row is not None


def get_active_blocks():
    conn = get_connection()
    rows = conn.execute(
        "SELECT ip, reason, blocked_at, expires_at FROM blocked_ips WHERE active = 1 ORDER BY id DESC"
    ).fetchall()
    conn.close()
    return rows


def get_expired_blocks():
    now = datetime.now().strftime(TIME_FORMAT)
    conn = get_connection()
    rows = conn.execute(
        "SELECT ip FROM blocked_ips WHERE active = 1 AND expires_at <= ?", (now,)
    ).fetchall()
    conn.close()
    return [r[0] for r in rows]


def deactivate_block(ip):
    conn = get_connection()
    conn.execute("UPDATE blocked_ips SET active = 0 WHERE ip = ? AND active = 1", (ip,))
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    add_alert("Test", "low", "Hello from the test")
    print(get_alerts())