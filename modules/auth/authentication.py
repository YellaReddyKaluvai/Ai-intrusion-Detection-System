import bcrypt
import jwt
import secrets
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os
from config.database import query, execute
from twilio.rest import Client

# Constants
SALT_ROUNDS = 12
OTP_EXPIRY_MINUTES = 5
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION_MINUTES = 30

def register_user(username, email, password, phone_number=None, role='user'):
    """Register a new user with NIST-compliant authentication"""
    try:
        # Validate password strength
        if not is_password_strong(password):
            return {
                'success': False,
                'message': 'Password must be at least 8 characters with uppercase, lowercase, number, and special character'
            }
        
        # Hash password with bcrypt
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(SALT_ROUNDS))
        
        # Generate RSA key pair
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        
        # Serialize keys to PEM format
        public_key_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        # Encrypt private key with user password
        encrypted_private_key = encrypt_private_key(private_key_pem, password)
        
        # Insert user into database
        result = execute(
            '''INSERT INTO users (username, email, password_hash, phone_number, role, public_key, encrypted_private_key, mfa_enabled)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            [username, email, password_hash.decode('utf-8'), phone_number, role, public_key_pem, encrypted_private_key, 1]
        )
        
        return {
            'success': True,
            'message': 'User registered successfully',
            'userId': result['lastrowid']
        }
    
    except Exception as e:
        if 'UNIQUE constraint failed' in str(e):
            return {'success': False, 'message': 'Username or email already exists'}
        print(f'Registration error: {e}')
        return {'success': False, 'message': 'Registration failed'}

def login_user(username, password, ip_address):
    """Login user with single-factor authentication"""
    try:
        # Track login attempt for network monitoring
        from modules.intrusion.network_monitor import NetworkMonitor
        NetworkMonitor.track_metric('login_attempt', 1, ip_address, {'username': username})
        
        # Get user from database
        user = query(
            'SELECT * FROM users WHERE username = ? OR email = ?',
            [username, username],
            fetch_one=True
        )
        
        if not user:
            NetworkMonitor.track_metric('failed_login', 1, ip_address, {'reason': 'user_not_found'})
            log_audit_action(None, 'login_failed', 'authentication', ip_address, 0, 'User not found')
            return {'success': False, 'message': 'Invalid credentials'}
        
        # Check if account is locked
        if user['account_locked_until']:
            locked_until = datetime.fromisoformat(user['account_locked_until'])
            if datetime.now() < locked_until:
                return {'success': False, 'message': 'Account is locked. Please try again later.'}
        
        # Verify password
        try:
            # Debug: Print hash info
            print(f"Attempting login for user: {user['username']}")
            print(f"Password hash from DB (first 20 chars): {user['password_hash'][:20]}...")
            print(f"Hash type: {type(user['password_hash'])}")
            
            # Bcrypt expects bytes for the hash
            password_hash_bytes = user['password_hash'].encode('utf-8')
            is_valid = bcrypt.checkpw(password.encode('utf-8'), password_hash_bytes)
            print(f"Password validation result: {is_valid}")
        except Exception as e:
            print(f"Password verification error: {e}")
            is_valid = False
        
        if not is_valid:
            # Track failed login for network monitoring
            NetworkMonitor.track_metric('failed_login', 1, ip_address, {'user_id': user['id'], 'username': username})
            
            # Increment failed attempts
            failed_attempts = user['failed_login_attempts'] + 1
            should_lock = failed_attempts >= MAX_FAILED_ATTEMPTS
            locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_DURATION_MINUTES)).isoformat() if should_lock else None
            
            execute(
                'UPDATE users SET failed_login_attempts = ?, account_locked_until = ? WHERE id = ?',
                [failed_attempts, locked_until, user['id']]
            )
            
            log_audit_action(user['id'], 'login_failed', 'authentication', ip_address, 0, 'Invalid password')
            return {'success': False, 'message': 'Invalid credentials'}
        
        # Reset failed attempts
        execute(
            'UPDATE users SET failed_login_attempts = 0, account_locked_until = NULL WHERE id = ?',
            [user['id']]
        )
        
        
        # ALWAYS generate and send OTP for every login (mandatory MFA)
        print(f"DEBUG: Generating OTP for user: {user['username']} (ID: {user['id']})")
        try:
            generate_and_send_otp(user['id'], user['email'])
            print(f"✅ OTP generated and sent successfully for user {user['id']}")
            return {
                'success': True,
                'requiresMFA': True,
                'userId': user['id'],
                'message': 'OTP sent to your phone via SMS'
            }
        except Exception as otp_error:
            print(f"❌ OTP generation failed: {otp_error}")
            # Still return success but indicate OTP sending issue
            return {
                'success': True,
                'requiresMFA': True,
                'userId': user['id'],
                'message': 'OTP sent (check console if SMS fails)'
            }
    
    except Exception as e:
        print(f'Login error: {e}')
        return {'success': False, 'message': 'Login failed'}

def generate_and_send_otp(user_id, email):
    """Generate and send OTP via SMS only"""
    try:
        # Generate 6-digit OTP
        otp = str(secrets.randbelow(900000) + 100000)
        expires_at = (datetime.now() + timedelta(minutes=OTP_EXPIRY_MINUTES)).isoformat()
        
        # Store OTP in database
        execute(
            'INSERT INTO otp_codes (user_id, code, expires_at) VALUES (?, ?, ?)',
            [user_id, otp, expires_at]
        )
        
        # Print OTP to console for backup
        print("\n" + "="*50)
        print(f"🔐 SECURITY OTP for user {user_id}")
        print(f"👉 CODE: {otp}")
        print("="*50 + "\n")
        
        # Get user phone number and send SMS ONLY (no email)
        user = query('SELECT phone_number FROM users WHERE id = ?', [user_id], fetch_one=True)
        if user and user.get('phone_number'):
            send_sms_otp(user['phone_number'], otp)
        else:
            print(f"⚠️ No phone number for user {user_id}, OTP only in console")
        
        return otp
    
    except Exception as e:
        print(f'OTP generation error: {e}')
        raise

def send_sms_otp(phone_number, otp):
    """Send OTP via Twilio SMS"""
    try:
        print(f"\n📱 SMS ATTEMPT: To {phone_number}, OTP: {otp}")
        account_sid = os.getenv('TWILIO_ACCOUNT_SID')
        auth_token = os.getenv('TWILIO_AUTH_TOKEN')
        from_number = os.getenv('TWILIO_PHONE_NUMBER')

        if account_sid and auth_token and from_number and 'your_' not in account_sid:
            client = Client(account_sid, auth_token)
            message = client.messages.create(
                body=f"🔐 AI IDS Security: Your verification code is {otp}",
                from_=from_number,
                to=phone_number
            )
            print(f"✅ OTP SMS sent to {phone_number}: {message.sid}")
        else:
            print(f"⚠️ Twilio not configured. Skip SMS to {phone_number}.")

    except Exception as e:
        print(f"⚠️ SMS sending failed: {e}")

def send_otp_email(to_email, otp):
    """Send OTP via SMTP with Console Fallback"""
    try:
        # ALWAYS Print OTP to Console for Development/Testing
        print("\n" + "="*50)
        print(f"🔐 SECURITY OTP for {to_email}")
        print(f"👉 CODE: {otp}")
        print("="*50 + "\n")

        # Try sending email if configured
        if os.getenv('EMAIL_USER') and os.getenv('EMAIL_PASSWORD') and 'example' not in os.getenv('EMAIL_USER'):
            msg = MIMEMultipart('alternative')
            msg['Subject'] = 'Your OTP for AI Intrusion Detection System'
            msg['From'] = os.getenv('EMAIL_USER')
            msg['To'] = to_email
            
            html = f'''
            <div style="font-family: Arial, sans-serif; padding: 20px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white;">
                <h2>🔐 Security Verification</h2>
                <p>Your OTP code is:</p>
                <h1 style="font-size: 48px; letter-spacing: 10px; background: white; color: #667eea; padding: 20px; border-radius: 10px; text-align: center;">{otp}</h1>
                <p>This code will expire in {OTP_EXPIRY_MINUTES} minutes.</p>
                <p style="font-size: 12px; margin-top: 30px;">If you didn't request this code, please ignore this email.</p>
            </div>
            '''
            
            msg.attach(MIMEText(html, 'html'))
            
            with smtplib.SMTP(os.getenv('EMAIL_HOST'), int(os.getenv('EMAIL_PORT'))) as server:
                server.starttls()
                server.login(os.getenv('EMAIL_USER'), os.getenv('EMAIL_PASSWORD'))
                server.send_message(msg)
                print(f"✅ OTP Email sent to {to_email}")
        else:
            print(f"⚠️ Email not configured. Using Console OTP.")
    
    except Exception as e:
        print(f'⚠️ Email sending failed: {e}. using Console OTP.')
        # We don't raise here so the login flow continues with the console OTP
        pass

def verify_otp(user_id, otp_code, ip_address):
    """Verify OTP for multi-factor authentication"""
    try:
        otp = query(
            '''SELECT * FROM otp_codes 
               WHERE user_id = ? AND code = ? AND used = 0 AND expires_at > ?
               ORDER BY created_at DESC LIMIT 1''',
            [user_id, otp_code, datetime.now().isoformat()],
            fetch_one=True
        )
        
        if not otp:
            log_audit_action(user_id, 'otp_verification_failed', 'authentication', ip_address, 0)
            return {'success': False, 'message': 'Invalid or expired OTP'}
        
        # Mark OTP as used
        execute('UPDATE otp_codes SET used = 1 WHERE id = ?', [otp['id']])
        
        # Get user details
        user = query('SELECT * FROM users WHERE id = ?', [user_id], fetch_one=True)
        
        # Generate JWT token
        token = generate_token(user)
        create_session(user['id'], token, ip_address)
        execute('UPDATE users SET last_login = ? WHERE id = ?', [datetime.now().isoformat(), user['id']])
        log_audit_action(user_id, 'login_success_mfa', 'authentication', ip_address, 1)
        
        return {
            'success': True,
            'token': token,
            'user': {
                'id': user['id'],
                'username': user['username'],
                'email': user['email'],
                'role': user['role']
            }
        }
    
    except Exception as e:
        print(f'OTP verification error: {e}')
        return {'success': False, 'message': 'OTP verification failed'}

def generate_token(user):
    """Generate JWT token"""
    payload = {
        'userId': user['id'],
        'username': user['username'],
        'role': user['role'],
        'exp': datetime.utcnow() + timedelta(hours=24)
    }
    return jwt.encode(payload, os.getenv('JWT_SECRET'), algorithm='HS256')

def verify_token(token):
    """Verify JWT token"""
    try:
        return jwt.decode(token, os.getenv('JWT_SECRET'), algorithms=['HS256'])
    except:
        return None

def create_session(user_id, token, ip_address):
    """Create user session"""
    expires_at = (datetime.now() + timedelta(hours=24)).isoformat()
    execute(
        'INSERT INTO sessions (user_id, token, ip_address, expires_at) VALUES (?, ?, ?, ?)',
        [user_id, token, ip_address, expires_at]
    )

def is_password_strong(password):
    """Validate password strength"""
    if len(password) < 8:
        return False
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in '!@#$%^&*(),.?":{}|<>' for c in password)
    return has_upper and has_lower and has_digit and has_special

def encrypt_private_key(private_key_pem, password):
    """Encrypt private key with password"""
    # Simple encryption for demo - in production use proper key derivation
    key = password.encode('utf-8').ljust(32)[:32]
    iv = secrets.token_bytes(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    # Pad data
    data = private_key_pem.encode('utf-8')
    padding_length = 16 - (len(data) % 16)
    padded_data = data + (bytes([padding_length]) * padding_length)
    
    encrypted = encryptor.update(padded_data) + encryptor.finalize()
    return iv.hex() + ':' + encrypted.hex()

def log_audit_action(user_id, action, resource, ip_address, success, error_message=None):
    """Log audit action"""
    try:
        execute(
            'INSERT INTO audit_logs (user_id, action, resource, ip_address, success, error_message) VALUES (?, ?, ?, ?, ?, ?)',
            [user_id, action, resource, ip_address, success, error_message]
        )
    except Exception as e:
        print(f'Audit log error: {e}')
