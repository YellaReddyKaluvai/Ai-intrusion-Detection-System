"""
Test Network Monitoring System
Simulate network activity and verify threat detection
"""
import requests
import time
import json
from concurrent.futures import ThreadPoolExecutor

BASE_URL = 'http://localhost:3000/api'

def login_user(username, password):
    """Attempt to login"""
    response = requests.post(
        f'{BASE_URL}/auth/login',
        json={'username': username, 'password': password}
    )
    return response.json()

def get_network_status(token):
    """Get current network status"""
    response = requests.get(
        f'{BASE_URL}/intrusion/network/status',
        headers={'Authorization': f'Bearer {token}'}
    )
    return response.json()

def test_concurrent_users():
    """Test 1: Simulate multiple concurrent users"""
    print("\n" + "="*60)
    print("TEST 1: Concurrent Users Limit")
    print("="*60)
    print("📊 Simulating multiple login attempts to test user limit...")
    
    # Try to create multiple sessions
    sessions = []
    for i in range(5):
        print(f"   Attempt {i+1}: Logging in...")
        result = login_user('testuser', 'TestPassword123!')
        if result.get('success'):
            sessions.append(result)
            print(f"   ✅ Session {i+1} created")
        time.sleep(0.5)
    
    print(f"\n✅ Created {len(sessions)} sessions")
    
def test_login_rate():
    """Test 2: Test login rate limiting"""
    print("\n" + "="*60)
    print("TEST 2: Login Attempts Rate Limiting")
    print("="*60)
    print("📊 Sending rapid login attempts to trigger rate limit...")
    
    def single_login(i):
        result = login_user(f'user{i}', 'password')
        return result
    
    # Send 15 login attempts rapidly
    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(single_login, range(15)))
    
    print(f"✅ Sent 15 login attempts in rapid succession")
    
def test_brute_force():
    """Test 3: Test brute force detection"""
    print("\n" + "="*60)
    print("TEST 3: Brute Force Attack Detection")
    print("="*60)
    print("📊 Simulating brute force with multiple failed logins...")
    
    # Send failed login attempts
    for i in range(8):
        result = login_user('testuser', 'wrongpassword123')
        print(f"   Failed attempt {i+1}: {result.get('message')}")
        time.sleep(0.2)
    
    print(f"\n✅ Sent multiple failed login attempts")

def check_status_and_threats(token):
    """Check network status and recent threats"""
    print("\n" + "="*60)
    print("RESULTS: Network Status & Detected Threats")
    print("="*60)
    
    # Get network status
    status_result = get_network_status(token)
    if status_result.get('success'):
        status = status_result['status']
        print("\n📊 Current Network Metrics:")
        print(f"   Active Users: {status['active_users']['current']}/{status['active_users']['limit']} - {status['active_users']['status'].upper()}")
        print(f"   Login Attempts: {status['login_attempts']['current']}/{status['login_attempts']['limit']} - {status['login_attempts']['status'].upper()}")
        print(f"   Failed Logins: {status['failed_logins']['current']}/{status['failed_logins']['limit']} - {status['failed_logins']['status'].upper()}")
    
    # Check recent threats
    response = requests.get(
        f'{BASE_URL}/intrusion/logs?limit=5',
        headers={'Authorization': f'Bearer {token}'}
    )
    
    if response.ok:
        data = response.json()
        threats = data.get('logs', [])
        recent_threats = [t for t in threats if 'System Monitor' in str(t.get('source_ip', ''))]
        
        print(f"\n🚨 Real Threats Detected: {len(recent_threats)}")
        for threat in recent_threats[:3]:
            print(f"   - [{threat['severity'].upper()}] {threat['threat_type']}")
            print(f"     {threat['description']}")

def main():
    print("\n" + "="*60)
    print("🧪 NETWORK MONITORING TEST SUITE")
    print("="*60)
    print("\nThis will test the real-time network monitoring system")
    print("and verify that threats are automatically detected.\n")
    
    input("Press Enter to start tests...")
    
    # First, login with valid credentials to get a token
    print("\n📝 Logging in to get admin token...")
    admin_result = login_user('admin', 'Admin@123')
    
    if not admin_result.get('success'):
        print("❌ Failed to login. Make sure you have an admin user.")
        print("   Create one with: python create_test_users.py")
        return
    
    # Wait for OTP if needed
    if admin_result.get('requiresMFA'):
        print("🔐 OTP Required - Check console for OTP code")
        otp = input("Enter OTP: ").strip()
        
        verify_response = requests.post(
            f'{BASE_URL}/auth/verify-otp',
            json={'userId': admin_result['userId'], 'otp': otp}
        )
        
        if verify_response.ok:
            admin_result = verify_response.json()
        else:
            print("❌ OTP verification failed")
            return
    
    token = admin_result.get('token')
    if not token:
        print("❌ No token received")
        return
    
    print("✅ Authentication successful!\n")
    
    # Run tests
    try:
        test_concurrent_users()
        time.sleep(2)
        
        test_login_rate()
        time.sleep(2)
        
        test_brute_force()
        time.sleep(2)
        
        check_status_and_threats(token)
        
        print("\n" + "="*60)
        print("✅ TEST SUITE COMPLETED")
        print("="*60)
        print("\nCheck the Network Monitor dashboard to see live metrics:")
        print("👉 http://localhost:3000/network-monitor.html")
        
    except Exception as e:
        print(f"\n❌ Test error: {e}")

if __name__ == '__main__':
    main()
