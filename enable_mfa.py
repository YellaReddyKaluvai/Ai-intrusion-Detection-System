import sqlite3

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Enable MFA for yellareddy email
cursor.execute('UPDATE users SET mfa_enabled = 1 WHERE email LIKE "%yellareddy%"')
conn.commit()

# Get user details
cursor.execute('SELECT username, email, phone_number, mfa_enabled FROM users WHERE email LIKE "%yellareddy%"')
user = cursor.fetchone()

if user:
    print('✅ MFA Enabled Successfully!')
    print(f'Username: {user[0]}')
    print(f'Email: {user[1]}')
    print(f'Phone: {user[2]}')
    print(f'MFA Status: {"Enabled" if user[3] else "Disabled"}')
else:
    print('❌ No user found')

conn.close()
