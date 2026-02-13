import sqlite3
import bcrypt

conn = sqlite3.connect('data/intrusion_detection.db')
cursor = conn.cursor()

# Define test users for each role
test_users = [
    {
        'username': 'TestUser',
        'email': 'user@test.com',
        'password': 'User@1234',
        'phone': '+919392645114',
        'role': 'user'
    },
    {
        'username': 'TestAnalyst',
        'email': 'analyst@test.com',
        'password': 'Analyst@1234',
        'phone': '+919392645114',
        'role': 'security_analyst'
    },
    {
        'username': 'TestAdmin',
        'email': 'admin@test.com',
        'password': 'Admin@1234',
        'phone': '+919392645114',
        'role': 'admin'
    }
]

print("=" * 60)
print("CREATING TEST USERS FOR ROLE-BASED TESTING")
print("=" * 60)

for user_data in test_users:
    # Hash password
    password_hash = bcrypt.hashpw(user_data['password'].encode('utf-8'), bcrypt.gensalt(12))
    
    # Insert user
    try:
        cursor.execute('''INSERT INTO users 
                          (username, email, password_hash, phone_number, role, public_key, encrypted_private_key, mfa_enabled)
                          VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                       (user_data['username'], user_data['email'], password_hash.decode('utf-8'), 
                        user_data['phone'], user_data['role'], 'PUBLIC_KEY', 'PRIVATE_KEY', 0))
        conn.commit()
        print(f"\n✅ Created {user_data['role'].upper()}:")
        print(f"   Email: {user_data['email']}")
        print(f"   Password: {user_data['password']}")
        print(f"   Role: {user_data['role']}")
    except sqlite3.IntegrityError:
        print(f"\n⚠️ {user_data['email']} already exists, skipping...")

print("\n" + "=" * 60)
print("TEST CREDENTIALS SUMMARY")
print("=" * 60)
print("\n🟦 USER (Basic Access):")
print("   Email: user@test.com")
print("   Password: User@1234")
print("   Expected: Dashboard only")

print("\n🟪 SECURITY ANALYST (Intermediate):")
print("   Email: analyst@test.com")
print("   Password: Analyst@1234")
print("   Expected: Dashboard + Encryption + QR Generator")

print("\n🟣 ADMIN (Full Access):")
print("   Email: admin@test.com")
print("   Password: Admin@1234")
print("   Expected: Dashboard + Encryption + QR Generator + Admin Panel")

print("\n" + "=" * 60)

conn.close()
