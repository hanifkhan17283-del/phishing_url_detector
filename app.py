import os
import re
from datetime import datetime
from urllib.parse import urlparse

import mysql.connector
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

load_dotenv()
app = Flask(__name__)

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "phishing_detector"),
    "port": int(os.getenv("DB_PORT", "3306")),
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "ow.ly", "shorturl.at"
}
SUSPICIOUS_WORDS = {
    "login", "verify", "account", "update", "secure", "banking",
    "password", "confirm", "wallet", "payment", "signin"
}


def get_connection():
    return mysql.connector.connect(**DB_CONFIG)


def initialize_database():
    """Create the scan-history table if it does not already exist."""
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INT AUTO_INCREMENT PRIMARY KEY,
            url VARCHAR(2048) NOT NULL,
            risk_score INT NOT NULL,
            risk_level VARCHAR(20) NOT NULL,
            reasons TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    cursor.close()
    conn.close()


def analyze_url(raw_url):
    """Analyze URL text only. This function does not open or visit the URL."""
    raw_url = raw_url.strip()
    if not raw_url:
        raise ValueError("Please enter a URL.")

    if len(raw_url) > 2048:
        raise ValueError("URL is too long (maximum 2048 characters).")

    candidate = raw_url if "://" in raw_url else "http://" + raw_url
    parsed = urlparse(candidate)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid web address, such as example.com.")

    host = parsed.hostname.lower()
    score = 0
    reasons = []

    def flag(points, message):
        nonlocal score
        score += points
        reasons.append(message)

    if parsed.scheme != "https":
        flag(10, "The URL does not use HTTPS.")

    if "@" in raw_url:
        flag(20, "The URL contains '@', which can hide the real destination.")

    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        flag(20, "The website uses an IP address instead of a normal domain name.")

    if "xn--" in host:
        flag(20, "The domain contains encoded international characters (punycode).")

    if host in SHORTENERS:
        flag(15, "The URL uses a link-shortening service.")

    if len(raw_url) > 75:
        flag(10, "The URL is unusually long.")

    if host.count("-") >= 2:
        flag(10, "The domain contains several hyphens.")

    labels = host.split(".")
    if len(labels) >= 5:
        flag(10, "The domain has many subdomain sections.")

    matched_words = sorted(word for word in SUSPICIOUS_WORDS if word in raw_url.lower())
    if matched_words:
        flag(10, "The URL contains sensitive words: " + ", ".join(matched_words) + ".")

    score = min(score, 100)
    if score >= 40:
        level = "High Risk"
    elif score >= 20:
        level = "Suspicious"
    else:
        level = "Low Risk"

    if not reasons:
        reasons.append("No basic warning signs were found by these simple checks.")

    return {
        "url": raw_url,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "note": "This is a basic rule-based estimate, not proof that a site is safe or malicious."
    }


def save_scan(result):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO scans (url, risk_score, risk_level, reasons) VALUES (%s, %s, %s, %s)",
        (result["url"], result["risk_score"], result["risk_level"], "\n".join(result["reasons"]))
    )
    conn.commit()
    cursor.close()
    conn.close()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True) or {}
    try:
        result = analyze_url(data.get("url", ""))
        save_scan(result)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except mysql.connector.Error:
        app.logger.exception("Database error while saving scan")
        return jsonify({"error": "Could not save the scan. Check your MySQL settings and try again."}), 500


@app.route("/api/history")
def history():
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("""
            SELECT id, url, risk_score, risk_level, scanned_at
            FROM scans ORDER BY scanned_at DESC LIMIT 10
        """)
        rows = cursor.fetchall()
        cursor.close()
        conn.close()
        for row in rows:
            if isinstance(row["scanned_at"], datetime):
                row["scanned_at"] = row["scanned_at"].strftime("%Y-%m-%d %H:%M")
        return jsonify(rows)
    except mysql.connector.Error:
        app.logger.exception("Database error while loading history")
        return jsonify({"error": "Could not load scan history. Check your MySQL settings."}), 500


if __name__ == "__main__":
    try:
        initialize_database()
        print("Database connection successful. Open http://127.0.0.1:5000")
    except mysql.connector.Error as exc:
        print("MySQL connection failed:", exc)
        print("Check that MySQL is running and your .env settings are correct.")
        raise SystemExit(1)
    app.run(debug=True)
