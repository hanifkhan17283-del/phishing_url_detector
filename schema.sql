CREATE DATABASE IF NOT EXISTS phishing_detector;
USE phishing_detector;

CREATE TABLE IF NOT EXISTS scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    risk_score INT NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    reasons TEXT,
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
