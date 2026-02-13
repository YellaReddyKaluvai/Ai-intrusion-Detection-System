
import requests
import json
import base64

BASE_URL = 'http://localhost:3000/api'
TOKEN = None

def get_token():
    global TOKEN
    if TOKEN: return TOKEN
    
    # Login to get token
    try:
        response = requests.post(f'{BASE_URL}/auth/login', json={
            'username': 'TestAdmin',
            'password': 'Admin@1234'
        })
        
        data = response.json()
        if data.get('success'):
            TOKEN = data.get('token')
            
            # Handle OTP if needed
            if data.get('requiresMFA'):
                userId = data.get('userId')
                print("   ⚠️  MFA Required. Checking console for OTP...")
                otp = input("   Enter OTP from console: ")
                
                verify_response = requests.post(f'{BASE_URL}/auth/verify-otp', json={
                    'userId': userId,
                    'otp': otp
                })
                verify_data = verify_response.json()
                if verify_data.get('success'):
                    TOKEN = verify_data.get('token')
                else:
                    print(f"   ❌ OTP Verification failed: {verify_data.get('message')}")
                    return None
            
            return TOKEN
        else:
            print(f"   ❌ Login failed: {data.get('message')}")
            return None
    except Exception as e:
        print(f"   ❌ Login error: {e}")
        return None

def test_aes():
    print("\n1. Testing AES Encryption/Decryption...")
    token = get_token()
    if not token: return
    
    headers = {'Authorization': f'Bearer {token}'}
    plaintext = "Hello World Secret Message"
    password = "SuperSecretPassword123!"
    
    # Encrypt
    try:
        enc_response = requests.post(f'{BASE_URL}/crypto/aes/encrypt', 
            json={'plaintext': plaintext, 'password': password}, headers=headers)
        enc_data = enc_response.json()
        
        if enc_data.get('success'):
            print("   Encryption Successful")
            encrypted = enc_data.get('encrypted')
            
            # Decrypt
            dec_response = requests.post(f'{BASE_URL}/crypto/aes/decrypt', 
                json={'encrypted': encrypted, 'password': password}, headers=headers)
            dec_data = dec_response.json()
            
            if dec_data.get('success') and dec_data.get('decrypted') == plaintext:
                print("   Decryption Successful")
            else:
                print(f"   Decryption Failed: {dec_data.get('message')} (Got: {dec_data.get('decrypted')})")
        else:
            print(f"   Encryption Failed: {enc_data.get('message')}")
            
    except Exception as e:
        print(f"   AES Error: {e}")

def test_rsa():
    print("\n2. Testing RSA Key Gen, Encryption, Decryption...")
    token = get_token()
    headers = {'Authorization': f'Bearer {token}'}
    plaintext = "RSA Secret Message"
    
    # Generate Keys
    try:
        keys_response = requests.post(f'{BASE_URL}/crypto/rsa/generate-keys', headers=headers)
        keys_data = keys_response.json()
        
        if keys_data.get('success'):
            print("   Key Generation Successful")
            public_key = keys_data.get('publicKey')
            private_key = keys_data.get('privateKey')
            
            # Encrypt
            enc_response = requests.post(f'{BASE_URL}/crypto/rsa/encrypt', 
                json={'plaintext': plaintext, 'publicKey': public_key}, headers=headers)
            enc_data = enc_response.json()
            
            if enc_data.get('success'):
                # Decrypt
                encrypted = enc_data.get('encrypted')
                dec_response = requests.post(f'{BASE_URL}/crypto/rsa/decrypt', 
                    json={'encrypted': encrypted, 'privateKey': private_key}, headers=headers)
                dec_data = dec_response.json()
                
                if dec_data.get('success') and dec_data.get('decrypted') == plaintext:
                    print("   RSA Encryption/Decryption Successful")
                else:
                    print(f"   RSA Decryption Failed: {dec_data.get('message')}")
            else:
                print(f"   RSA Encryption Failed: {enc_data.get('message')}")
        else:
            print(f"   Key Generatred Failed: {keys_data.get('message')}")

    except Exception as e:
        print(f"   RSA Error: {e}")

def test_hybrid():
    print("\n3. Testing Hybrid Encryption...")
    token = get_token()
    headers = {'Authorization': f'Bearer {token}'}
    plaintext = "Hybrid Secret Message with Long Content"
    
    try:
        # We need RSA keys first
        keys_data = requests.post(f'{BASE_URL}/crypto/rsa/generate-keys', headers=headers).json()
        public_key = keys_data.get('publicKey')
        private_key = keys_data.get('privateKey')

        enc_response = requests.post(f'{BASE_URL}/crypto/hybrid/encrypt', 
            json={'plaintext': plaintext, 'publicKey': public_key}, headers=headers)
        enc_data = enc_response.json()
        
        if enc_data.get('success'):
            dec_response = requests.post(f'{BASE_URL}/crypto/hybrid/decrypt', 
                json={
                    'encryptedData': enc_data.get('encryptedData'),
                    'encryptedKey': enc_data.get('encryptedKey'),
                    'privateKey': private_key
                }, headers=headers)
            dec_data = dec_response.json()
            
            if dec_data.get('success') and dec_data.get('decrypted') == plaintext:
                print("   Hybrid Encryption/Decryption Successful")
            else:
                 print(f"   Hybrid Decryption Failed: {dec_data.get('message')}")
        else:
            print(f"   Hybrid Encryption Failed: {enc_data.get('message')}")
            
    except Exception as e:
        print(f"   Hybrid Error: {e}")

def test_signature():
    print("\n4. Testing Digital Signature...")
    token = get_token()
    headers = {'Authorization': f'Bearer {token}'}
    data_to_sign = "Important Contract"
    
    try:
        keys_data = requests.post(f'{BASE_URL}/crypto/rsa/generate-keys', headers=headers).json()
        public_key = keys_data.get('publicKey')
        private_key = keys_data.get('privateKey')
        
        # Sign
        sign_response = requests.post(f'{BASE_URL}/crypto/signature/sign',
            json={'data': data_to_sign, 'privateKey': private_key}, headers=headers)
        sign_data = sign_response.json()
        
        if sign_data.get('success'):
            signature = sign_data.get('signature')
            
            # Verify
            verify_response = requests.post(f'{BASE_URL}/crypto/signature/verify',
                json={'data': data_to_sign, 'signature': signature, 'publicKey': public_key}, headers=headers)
            verify_data = verify_response.json()
            
            if verify_data.get('success') and verify_data.get('valid'):
                print("   Signature Verified")
            else:
                print(f"   Signature Verification Failed: {verify_data.get('message')}")
        else:
             print(f"   Signing Failed: {sign_data.get('message')}")
             
    except Exception as e:
        print(f"   Signature Error: {e}")

def test_hashing():
    print("\n5. Testing SHA256 Hashing...")
    token = get_token()
    headers = {'Authorization': f'Bearer {token}'}
    text = "HashMe"
    
    try:
        response = requests.post(f'{BASE_URL}/crypto/hash/sha256',
            json={'data': text}, headers=headers)
        result = response.json()
        
        if result.get('success'):
            print(f"   Hashing Successful: {result.get('hash')}")
        else:
            print(f"   Hashing Failed: {result.get('message')}")
            
    except Exception as e:
        print(f"   Hashing Error: {e}")

def test_base64():
    print("\n6. Testing Base64 Encoding...")
    token = get_token()
    headers = {'Authorization': f'Bearer {token}'}
    text = "Encode Me"
    
    try:
        # Encode
        enc_response = requests.post(f'{BASE_URL}/crypto/base64/encode',
            json={'data': text}, headers=headers)
        enc_data = enc_response.json()
        
        if enc_data.get('success'):
            encoded = enc_data.get('encoded')
            
            # Decode
            dec_response = requests.post(f'{BASE_URL}/crypto/base64/decode',
                json={'encoded': encoded}, headers=headers)
            dec_data = dec_response.json()
            
            if dec_data.get('success') and dec_data.get('decoded') == text:
                print("   Base64 Conversion Successful")
            else:
                print(f"   Base64 Decode Failed: {dec_data.get('message')}")
        else:
            print(f"   Base64 Encode Failed: {enc_data.get('message')}")

    except Exception as e:
        print(f"   Base64 Error: {e}")

if __name__ == '__main__':
    print("Testing Crypto Endpoints...")
    test_aes()
    test_rsa()
    test_hybrid()
    test_signature()
    test_hashing()
    test_base64()
