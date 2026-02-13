import sqlite3
import os
from contextlib import contextmanager
from threading import Lock

# Database configuration
DB_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data')
DB_PATH = os.path.join(DB_DIR, 'intrusion_detection.db')
SCHEMA_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'database', 'schema.sql')

# Thread-safe database access
db_lock = Lock()

def init_database():
    """Initialize database and create schema if needed"""
    # Create data directory if it doesn't exist
    os.makedirs(DB_DIR, exist_ok=True)
    
    # Check if database exists
    db_exists = os.path.exists(DB_PATH)
    
    if not db_exists:
        print('📋 Creating new database...')
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        
        # Read and execute schema
        with open(SCHEMA_PATH, 'r', encoding='utf-8') as f:
            schema = f.read()
            conn.executescript(schema)
        
        conn.commit()
        conn.close()
        print('✅ Database schema initialized successfully')
    else:
        print('✅ SQLite database loaded successfully')
    
    print(f'📁 Database location: {DB_PATH}')

@contextmanager
def get_db():
    """Get database connection with context manager"""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        conn.close()

def query(sql, params=None, fetch_one=False):
    """Execute a query and return results"""
    with db_lock:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, params or [])
            
            if sql.strip().upper().startswith('SELECT'):
                if fetch_one:
                    result = cursor.fetchone()
                    return dict(result) if result else None
                else:
                    results = cursor.fetchall()
                    return [dict(row) for row in results]
            else:
                return {
                    'rowcount': cursor.rowcount,
                    'lastrowid': cursor.lastrowid
                }

def execute(sql, params=None):
    """Execute a non-query statement"""
    with db_lock:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(sql, params or [])
            return {
                'rowcount': cursor.rowcount,
                'lastrowid': cursor.lastrowid
            }
