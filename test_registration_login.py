import requests
import json

API_URL = 'http://localhost:3000/api'

# Test 1: Register a new user
print("=" * 50)
print("TEST 1: REGISTRATION")
print("=" * 50)

register_data = {
    'username': 'TestUser123',
    'email': 'test@example.com',
    'password': 'Test@1234',
    'phone': '+919999999999'
}

try:
    response = requests.post(f'{API_URL}/auth/register', json=register_data)
    print(f"Status: {response.status_code}")
    print(f"Response: {response.json()}")
    
    if response.status_code == 201:
        print("✅ REGISTRATION SUCCESS!")
        
        # Test 2: Login with the same credentials
        print("\n" + "=" * 50)
        print("TEST 2: LOGIN WITH SAME CREDENTIALS")
        print("=" * 50)
        
        login_data = {
            'username': 'test@example.com',  # Using email
            'password': 'Test@1234'
        }
        
        login_response = requests.post(f'{API_URL}/auth/login', json=login_data)
        print(f"Status: {login_response.status_code}")
        print(f"Response: {login_response.json()}")
        
        if login_response.status_code == 200:
            print("✅ LOGIN SUCCESS!")
        else:
            print("❌ LOGIN FAILED - This is the bug!")
    else:
        print("❌ REGISTRATION FAILED")
        
except requests.exceptions.ConnectionError:
    print("❌ Server not running on localhost:3000")
except Exception as e:
    print(f"❌ Error: {e}")
