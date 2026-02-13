import sqlite3

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Delete all users
cursor.execute('DELETE FROM users')
print(f'✅ Deleted all users')

# Delete all OTP codes
cursor.execute('DELETE FROM otp_codes')
print(f'✅ Deleted all OTP codes')

# Delete all sessions
cursor.execute('DELETE FROM sessions')
print(f'✅ Deleted all sessions')

# Delete all audit logs (optional, but for clean start)
cursor.execute('DELETE FROM audit_logs')
print(f'✅ Deleted all audit logs')

conn.commit()

# Verify database is empty
cursor.execute('SELECT COUNT(*) FROM users')
user_count = cursor.fetchone()[0]

cursor.execute('SELECT COUNT(*) FROM otp_codes')
otp_count = cursor.fetchone()[0]

cursor.execute('SELECT COUNT(*) FROM sessions')
session_count = cursor.fetchone()[0]

print('\n' + '='*50)
print('DATABASE CLEANED!')
print('='*50)
print(f'Users: {user_count}')
print(f'OTP Codes: {otp_count}')
print(f'Sessions: {session_count}')
print('\n✅ Database is now completely empty and ready for fresh signups!')

conn.close()
