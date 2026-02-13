import sqlite3
import bcrypt

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Set a simple password for testing: "Password123!"
new_password = "Password123!"
password_hash = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt(12))

# Update the user - disable MFA temporarily
cursor.execute('''UPDATE users 
                  SET password_hash = ?, mfa_enabled = 0 
                  WHERE email LIKE "%yellareddy%"''', 
               (password_hash.decode('utf-8'),))
conn.commit()

# Get user details
cursor.execute('SELECT username, email, phone_number, mfa_enabled FROM users WHERE email LIKE "%yellareddy%"')
user = cursor.fetchone()

if user:
    print('✅ LOGIN CREDENTIALS RESET!')
    print(f'\nUsername: {user[0]}')
    print(f'Email: {user[1]}')
    print(f'NEW Password: Password123!')
    print(f'MFA: {"Enabled" if user[3] else "DISABLED (for easy login)"}')
    print('\n🔑 USE THESE TO LOGIN NOW:')
    print(f'   Username OR Email: {user[0]} OR {user[1]}')
    print(f'   Password: Password123!')
else:
    print('❌ No user found')

conn.close()
