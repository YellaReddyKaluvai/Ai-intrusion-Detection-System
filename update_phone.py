import sqlite3

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Update phone number for yellareddy email
cursor.execute('UPDATE users SET phone_number = ? WHERE email LIKE "%yellareddy%"', ('+919392645114',))
conn.commit()

# Get user details
cursor.execute('SELECT username, email, phone_number, mfa_enabled FROM users WHERE email LIKE "%yellareddy%"')
user = cursor.fetchone()

if user:
    print('✅ User Updated Successfully!')
    print(f'Username: {user[0]}')
    print(f'Email: {user[1]}')
    print(f'Phone: {user[2]}')
    print(f'MFA Status: {"Enabled" if user[3] else "Disabled"}')
else:
    print('❌ No user found')

conn.close()
