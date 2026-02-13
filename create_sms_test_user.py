import sqlite3
import bcrypt

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Create test user with Twilio phone number
email = 'smstest@example.com'
username = 'SMSTest'
password = 'Test@1234'
phone = '+919392645114'  # Your Twilio number

# Hash password
password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(12))

# Generate dummy RSA keys (simplified for testing)
public_key = 'PUBLIC_KEY_PLACEHOLDER'
encrypted_private_key = 'PRIVATE_KEY_PLACEHOLDER'

# Insert user
cursor.execute('''INSERT INTO users 
                  (username, email, password_hash, phone_number, role, public_key, encrypted_private_key, mfa_enabled)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
               (username, email, password_hash.decode('utf-8'), phone, 'user', public_key, encrypted_private_key, 1))

conn.commit()

print('✅ TEST ACCOUNT CREATED!')
print('\n' + '='*50)
print('LOGIN CREDENTIALS:')
print('='*50)
print(f'Email: {email}')
print(f'Username: {username}')
print(f'Password: {password}')
print(f'Phone: {phone}')
print(f'MFA: ENABLED (SMS will be sent)')
print('\n📱 When you login, SMS will be sent to: ' + phone)
print('='*50)

conn.close()
