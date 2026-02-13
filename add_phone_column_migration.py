"""
Migration script to add phone_number column to users table if it doesn't exist
"""
import sqlite3
import os

def migrate_database():
    """Add phone_number column to users table"""
    db_path = os.path.join('data', 'intrusion_detection.db')
    
    if not os.path.exists(db_path):
        print(f"❌ Database not found at {db_path}")
        return
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    try:
        # Check if phone_number column exists
        cursor.execute("PRAGMA table_info(users)")
        columns = [column[1] for column in cursor.fetchall()]
        
        if 'phone_number' not in columns:
            print("📱 Adding phone_number column to users table...")
            cursor.execute('ALTER TABLE users ADD COLUMN phone_number TEXT')
            conn.commit()
            print("✅ phone_number column added successfully!")
        else:
            print("✅ phone_number column already exists")
        
        # Verify the column was added
        cursor.execute("PRAGMA table_info(users)")
        columns = cursor.fetchall()
        print("\n📋 Current users table schema:")
        for col in columns:
            print(f"   - {col[1]} ({col[2]})")
        
    except Exception as e:
        print(f"❌ Migration error: {e}")
        conn.rollback()
    finally:
        conn.close()

if __name__ == '__main__':
    migrate_database()
