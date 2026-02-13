import sqlite3

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

cursor.execute('SELECT username, email, phone_number, mfa_enabled FROM users WHERE email = "smstest@example.com"')
user = cursor.fetchone()

if user:
    print('Current User Status:')
    print(f'Username: {user[0]}')
    print(f'Email: {user[1]}')
    print(f'Phone: {user[2]}')
    print(f'MFA Enabled: {user[3]}')
    print()
    
    if user[3] == 0:
        print('⚠️ MFA IS DISABLED - Fixing now...')
        cursor.execute('UPDATE users SET mfa_enabled = 1 WHERE email = "smstest@example.com"')
        conn.commit()
        print('✅ MFA RE-ENABLED!')
    else:
        print('✅ MFA is already enabled')
else:
    print('❌ User not found')

conn.close()
