-- SQLite Schema for AI Intrusion Detection System
-- Drop existing tables if they exist
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS digital_signatures;
DROP TABLE IF EXISTS encryption_keys;
DROP TABLE IF EXISTS intrusion_logs;
DROP TABLE IF EXISTS access_control_matrix;
DROP TABLE IF EXISTS ac_objects;
DROP TABLE IF EXISTS otp_codes;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;

-- Users table
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    phone_number TEXT,
    role TEXT NOT NULL DEFAULT 'user',
    mfa_enabled INTEGER DEFAULT 1,
    failed_login_attempts INTEGER DEFAULT 0,
    account_locked_until TEXT,
    public_key TEXT,
    encrypted_private_key TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    last_login TEXT,
    CHECK (role IN ('admin', 'security_analyst', 'user'))
);

-- Sessions table
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- OTP codes table
CREATE TABLE otp_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    code TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL,
    used INTEGER DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Access Control Objects table
CREATE TABLE ac_objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    object_name TEXT UNIQUE NOT NULL,
    description TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

-- Access Control Matrix table
CREATE TABLE access_control_matrix (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_role TEXT NOT NULL,
    object_id INTEGER NOT NULL,
    can_read INTEGER DEFAULT 0,
    can_write INTEGER DEFAULT 0,
    can_execute INTEGER DEFAULT 0,
    can_delete INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (object_id) REFERENCES ac_objects(id) ON DELETE CASCADE,
    UNIQUE(subject_role, object_id)
);

-- Intrusion Logs table
CREATE TABLE intrusion_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    description TEXT,
    status TEXT DEFAULT 'detected',
    detected_by INTEGER,
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    resolved_at TEXT,
    FOREIGN KEY (detected_by) REFERENCES users(id),
    CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CHECK (status IN ('detected', 'investigating', 'resolved', 'false_positive'))
);

-- Encryption Keys table
CREATE TABLE encryption_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    key_type TEXT NOT NULL,
    public_key TEXT,
    encrypted_private_key TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CHECK (key_type IN ('rsa', 'dh', 'aes'))
);

-- Digital Signatures table
CREATE TABLE digital_signatures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    data_hash TEXT NOT NULL,
    signature TEXT NOT NULL,
    algorithm TEXT DEFAULT 'RSA-SHA256',
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    verified INTEGER DEFAULT 0,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- Audit Logs table
CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    action TEXT NOT NULL,
    resource TEXT,
    ip_address TEXT,
    success INTEGER DEFAULT 1,
    error_message TEXT,
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);

-- Insert Access Control Objects
INSERT INTO ac_objects (object_name, description) VALUES
('threat_logs', 'Intrusion detection and threat logs'),
('system_config', 'System configuration and settings'),
('reports', 'Security reports and analytics');

-- Insert Access Control Matrix
-- Admin permissions (full access to all objects)
INSERT INTO access_control_matrix (subject_role, object_id, can_read, can_write, can_execute, can_delete) VALUES
('admin', 1, 1, 1, 1, 1),  -- threat_logs
('admin', 2, 1, 1, 1, 1),  -- system_config
('admin', 3, 1, 1, 1, 1);  -- reports

-- Security Analyst permissions
INSERT INTO access_control_matrix (subject_role, object_id, can_read, can_write, can_execute, can_delete) VALUES
('security_analyst', 1, 1, 1, 1, 0),  -- threat_logs: read, write, execute
('security_analyst', 2, 1, 0, 0, 0),  -- system_config: read only
('security_analyst', 3, 1, 1, 0, 0);  -- reports: read, write

-- User permissions (read-only)
INSERT INTO access_control_matrix (subject_role, object_id, can_read, can_write, can_execute, can_delete) VALUES
('user', 1, 1, 0, 0, 0),  -- threat_logs: read only
('user', 2, 0, 0, 0, 0),  -- system_config: no access
('user', 3, 1, 0, 0, 0);  -- reports: read only

-- Insert sample intrusion logs
INSERT INTO intrusion_logs (threat_type, severity, source_ip, destination_ip, description, status) VALUES
('SQL Injection Attempt', 'critical', '192.168.1.100', '10.0.0.5', 'Detected SQL injection attempt in login form', 'investigating'),
('Brute Force Attack', 'high', '203.0.113.45', '10.0.0.5', 'Multiple failed login attempts detected', 'detected'),
('Port Scanning', 'medium', '198.51.100.23', '10.0.0.5', 'Suspicious port scanning activity detected', 'resolved'),
('DDoS Attack', 'critical', '192.0.2.78', '10.0.0.5', 'Distributed denial of service attack detected', 'investigating'),
('Malware Detection', 'high', '172.16.0.50', '10.0.0.5', 'Malicious file upload attempt blocked', 'resolved'),
('Unauthorized Access', 'high', '10.0.0.100', '10.0.0.5', 'Unauthorized access attempt to admin panel', 'detected'),
('XSS Attempt', 'medium', '192.168.2.45', '10.0.0.5', 'Cross-site scripting attempt in user input', 'resolved'),
('Data Exfiltration', 'critical', '203.0.113.89', '10.0.0.5', 'Suspicious data transfer detected', 'investigating');

-- Network Configuration table for real-time monitoring
CREATE TABLE network_config (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    config_key TEXT UNIQUE NOT NULL,
    config_value TEXT NOT NULL,
    description TEXT,
    updated_by INTEGER,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (updated_by) REFERENCES users(id)
);

-- Network Metrics table for tracking real-time activity
CREATE TABLE network_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    metric_type TEXT NOT NULL,
    metric_value INTEGER NOT NULL,
    source_ip TEXT,
    additional_data TEXT,
    timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
    CHECK (metric_type IN ('active_users', 'login_attempt', 'failed_login', 'api_request', 'connection'))
);

-- Default network configuration
INSERT INTO network_config (config_key, config_value, description) VALUES
('max_concurrent_users', '100', 'Maximum number of concurrent users allowed in the network'),
('max_login_attempts_per_min', '10', 'Maximum login attempts allowed per minute'),
('max_failed_logins_per_min', '5', 'Maximum failed login attempts per minute before alert'),
('monitoring_enabled', 'true', 'Enable real-time network monitoring'),
('auto_threat_detection', 'true', 'Automatically generate threat alerts when thresholds exceeded');

-- Create indexes for better performance
CREATE INDEX idx_sessions_token ON sessions(token);
CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_otp_user_id ON otp_codes(user_id);
CREATE INDEX idx_intrusion_severity ON intrusion_logs(severity);
CREATE INDEX idx_intrusion_status ON intrusion_logs(status);
CREATE INDEX idx_audit_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_network_metrics_type ON network_metrics(metric_type);
CREATE INDEX idx_network_metrics_timestamp ON network_metrics(timestamp);

