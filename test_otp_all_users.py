"""
Test OTP generation for both new and existing users
This verifies that OTP is sent for every login attempt
"""
import requests
import json

BASE_URL = 'http://localhost:3000/api/auth'

def test_login_with_otp(username, password):
    """Test login and verify OTP generation"""
    print(f"\n{'='*60}")
    print(f"🧪 Testing login for: {username}")
    print(f"{'='*60}")
    
    # Attempt login
    response = requests.post(
        f'{BASE_URL}/login',
        json={'username': username, 'password': password},
        headers={'Content-Type': 'application/json'}
    )
    
    print(f"\n📡 Response Status: {response.status_code}")
    print(f"📦 Response Body:")
    print(json.dumps(response.json(), indent=2))
    
    if response.status_code == 200:
        data = response.json()
        if data.get('requiresMFA'):
            print(f"\n✅ SUCCESS: OTP generation triggered!")
            print(f"   - User ID: {data.get('userId')}")
            print(f"   - Message: {data.get('message')}")
            print(f"   - Requires MFA: {data.get('requiresMFA')}")
            return True, data.get('userId')
        else:
            print(f"\n❌ FAIL: Login succeeded but OTP was NOT required!")
            return False, None
    else:
        print(f"\n❌ FAIL: Login failed - {response.json().get('message')}")
        return False, None

def test_verify_otp(user_id, otp_code):
    """Test OTP verification"""
    print(f"\n{'='*60}")
    print(f"🔐 Testing OTP verification for user ID: {user_id}")
    print(f"{'='*60}")
    
    response = requests.post(
        f'{BASE_URL}/verify-otp',
        json={'userId': user_id, 'otp': otp_code},
        headers={'Content-Type': 'application/json'}
    )
    
    print(f"\n📡 Response Status: {response.status_code}")
    print(f"📦 Response Body:")
    print(json.dumps(response.json(), indent=2))
    
    if response.status_code == 200:
        data = response.json()
        if data.get('success') and data.get('token'):
            print(f"\n✅ SUCCESS: OTP verified, login complete!")
            return True
        else:
            print(f"\n❌ FAIL: OTP verification failed")
            return False
    else:
        print(f"\n❌ FAIL: {response.json().get('message')}")
        return False

def main():
    """Run comprehensive OTP tests"""
    print("\n" + "="*60)
    print("🚀 OTP AUTHENTICATION TEST SUITE")
    print("="*60)
    print("\nThis test verifies that OTP is sent for EVERY login attempt")
    print("regardless of whether the email is new or existing.\n")
    
    # Test 1: Existing user (if you have one)
    print("\n📋 TEST 1: Testing with an existing user")
    print("-" * 60)
    username1 = input("Enter existing username/email: ").strip()
    password1 = input("Enter password: ").strip()
    
    success1, user_id1 = test_login_with_otp(username1, password1)
    
    if success1 and user_id1:
        print("\n🔐 Check your console/SMS for OTP code")
        otp1 = input("Enter OTP code: ").strip()
        test_verify_otp(user_id1, otp1)
    
    # Test 2: Another user
    print("\n\n📋 TEST 2: Testing with another user (to verify consistency)")
    print("-" * 60)
    test_another = input("Test another user? (y/n): ").strip().lower()
    
    if test_another == 'y':
        username2 = input("Enter username/email: ").strip()
        password2 = input("Enter password: ").strip()
        
        success2, user_id2 = test_login_with_otp(username2, password2)
        
        if success2 and user_id2:
            print("\n🔐 Check your console/SMS for OTP code")
            otp2 = input("Enter OTP code: ").strip()
            test_verify_otp(user_id2, otp2)
    
    print("\n" + "="*60)
    print("✅ TEST SUITE COMPLETED")
    print("="*60)

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️ Tests interrupted by user")
    except Exception as e:
        print(f"\n\n❌ Test error: {e}")
