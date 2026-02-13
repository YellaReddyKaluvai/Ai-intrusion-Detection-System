from flask import Blueprint, request, jsonify
from modules.auth.authentication import register_user, login_user, verify_otp
from modules.auth.authorization import authenticate_token, get_subject_permissions
from modules.encoding.encoder import QRCodeGenerator

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['POST'])
def register():
    """Register new user"""
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        phone_number = data.get('phone')
        role = data.get('role', 'user')
        
        if not username or not email or not password:
            return jsonify({
                'success': False,
                'message': 'Username, email, and password are required'
            }), 400
        
        result = register_user(username, email, password, phone_number, role)
        status_code = 201 if result['success'] else 400
        return jsonify(result), status_code
    
    except Exception as e:
        print(f'Register route error: {e}')
        return jsonify({'success': False, 'message': 'Registration failed'}), 500

@auth_bp.route('/login', methods=['POST'])
def login():
    """Login user"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')
        ip_address = request.remote_addr
        
        if not username or not password:
            return jsonify({
                'success': False,
                'message': 'Username and password are required'
            }), 400
        
        result = login_user(username, password, ip_address)
        status_code = 200 if result['success'] else 401
        return jsonify(result), status_code
    
    except Exception as e:
        print(f'Login route error: {e}')
        return jsonify({'success': False, 'message': 'Login failed'}), 500

@auth_bp.route('/verify-otp', methods=['POST'])
def verify_otp_route():
    """Verify OTP for MFA"""
    try:
        data = request.get_json()
        user_id = data.get('userId')
        otp = data.get('otp')
        ip_address = request.remote_addr
        
        if not user_id or not otp:
            return jsonify({
                'success': False,
                'message': 'User ID and OTP are required'
            }), 400
        
        result = verify_otp(user_id, otp, ip_address)
        status_code = 200 if result['success'] else 401
        return jsonify(result), status_code
    
    except Exception as e:
        print(f'OTP verification route error: {e}')
        return jsonify({'success': False, 'message': 'OTP verification failed'}), 500

@auth_bp.route('/me', methods=['GET'])
@authenticate_token
def get_user_info():
    """Get current user info"""
    try:
        permissions = get_subject_permissions(request.user['role'])
        return jsonify({
            'success': True,
            'user': request.user,
            'permissions': permissions
        })
    except Exception as e:
        print(f'Get user info error: {e}')
        return jsonify({'success': False, 'message': 'Failed to get user info'}), 500

@auth_bp.route('/qr-code', methods=['GET'])
@authenticate_token
def generate_qr_code():
    """Generate authentication QR code"""
    try:
        auth_header = request.headers.get('Authorization')
        token = auth_header.split(' ')[1]
        
        result = QRCodeGenerator.generate_auth_qr(
            request.user['userId'],
            request.user['username'],
            token
        )
        
        return jsonify(result)
    except Exception as e:
        print(f'QR code generation error: {e}')
        return jsonify({'success': False, 'message': 'QR code generation failed'}), 500

@auth_bp.route('/logout', methods=['POST'])
@authenticate_token
def logout():
    """Logout user"""
    # In production, invalidate the session here
    return jsonify({'success': True, 'message': 'Logged out successfully'})
