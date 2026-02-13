"""
Migration script to add network monitoring tables to existing database
"""
import sqlite3
import os

def migrate_network_tables():
    """Add network_config and network_metrics tables"""
    db_path = os.path.join('data', 'intrusion_detection.db')
    
    if not os.path.exists(db_path):
        print(f"❌ Database not found at {db_path}")
        return
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    try:
        # Check if tables already exist
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='network_config'")
        if cursor.fetchone():
            print("✅ Network tables already exist")
            return
        
        print("📊 Creating network monitoring tables...")
        
        # Create network_config table
        cursor.execute('''
            CREATE TABLE network_config (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                config_key TEXT UNIQUE NOT NULL,
                config_value TEXT NOT NULL,
                description TEXT,
                updated_by INTEGER,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (updated_by) REFERENCES users(id)
            )
        ''')
        
        # Create network_metrics table
        cursor.execute('''
            CREATE TABLE network_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                metric_type TEXT NOT NULL,
                metric_value INTEGER NOT NULL,
                source_ip TEXT,
                additional_data TEXT,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                CHECK (metric_type IN ('active_users', 'login_attempt', 'failed_login', 'api_request', 'connection'))
            )
        ''')
        
        # Insert default configuration
        cursor.executemany('''
            INSERT INTO network_config (config_key, config_value, description) VALUES (?, ?, ?)
        ''', [
            ('max_concurrent_users', '100', 'Maximum number of concurrent users allowed in the network'),
            ('max_login_attempts_per_min', '10', 'Maximum login attempts allowed per minute'),
            ('max_failed_logins_per_min', '5', 'Maximum failed login attempts per minute before alert'),
            ('monitoring_enabled', 'true', 'Enable real-time network monitoring'),
            ('auto_threat_detection', 'true', 'Automatically generate threat alerts when thresholds exceeded')
        ])
        
        # Create indexes
        cursor.execute('CREATE INDEX idx_network_metrics_type ON network_metrics(metric_type)')
        cursor.execute('CREATE INDEX idx_network_metrics_timestamp ON network_metrics(timestamp)')
        
        conn.commit()
        print("✅ Network monitoring tables created successfully!")
        
        # Verify tables
        cursor.execute("SELECT * FROM network_config")
        configs = cursor.fetchall()
        print(f"\n📋 Network Configuration ({len(configs)} entries):")
        for config in configs:
            print(f"   - {config[1]}: {config[2]}")
        
    except Exception as e:
        print(f"❌ Migration error: {e}")
        conn.rollback()
    finally:
        conn.close()

if __name__ == '__main__':
    migrate_network_tables()
