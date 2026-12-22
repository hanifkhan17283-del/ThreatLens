-- MySQL schema (only needed when DB_ENGINE=mysql; the app also creates it automatically)
CREATE DATABASE IF NOT EXISTS phishing_detector;
USE phishing_detector;

CREATE TABLE IF NOT EXISTS scans (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url VARCHAR(2048) NOT NULL,
    domain VARCHAR(255),
    risk_score INT NOT NULL,
    risk_level VARCHAR(20) NOT NULL,
    reasons TEXT,
    details MEDIUMTEXT,
    scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_scanned_at (scanned_at)
);
