from flask import Flask, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()

# Initialize Flask app
app = Flask(__name__, static_folder='public', static_url_path='')

# Configuration
app.config['SECRET_KEY'] = os.getenv('SESSION_SECRET', 'dev-secret-key')
app.config['JWT_SECRET'] = os.getenv('JWT_SECRET', 'dev-jwt-secret')

# CORS configuration
CORS(app, resources={
    r"/api/*": {
        "origins": "*",
        "methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        "allow_headers": ["Content-Type", "Authorization"]
    }
})

# Rate limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["100 per 15 minutes"],
    storage_uri="memory://"
)

# Initialize database
from config.database import init_database
init_database()

# Register blueprints
from routes.auth import auth_bp
from routes.crypto import crypto_bp
from routes.intrusion import intrusion_bp
from routes.admin import admin_bp

app.register_blueprint(auth_bp, url_prefix='/api/auth')
app.register_blueprint(crypto_bp, url_prefix='/api/crypto')
app.register_blueprint(intrusion_bp, url_prefix='/api/intrusion')
app.register_blueprint(admin_bp, url_prefix='/api/admin')

# Health check endpoint
@app.route('/api/health')
def health_check():
    return jsonify({
        'status': 'ok',
        'message': 'AI Intrusion Detection System is running'
    })

# Serve index.html for root
@app.route('/')
def index():
    return app.send_static_file('index.html')

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({
        'success': False,
        'message': 'Resource not found'
    }), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({
        'success': False,
        'message': 'Internal server error'
    }), 500

@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({
        'success': False,
        'message': 'Rate limit exceeded. Please try again later.'
    }), 429

if __name__ == '__main__':
    port = int(os.getenv('PORT', 3000))
    debug = os.getenv('FLASK_ENV') == 'development'
    
    print(f"""
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║   🛡️  AI INTRUSION DETECTION SYSTEM                      ║
║                                                           ║
║   Server running on: http://localhost:{port}              ║
║   Environment: {os.getenv('FLASK_ENV', 'development')}                              ║
║                                                           ║
║   Security Features:                                      ║
║   ✅ NIST-Compliant Authentication                        ║
║   ✅ Multi-Factor Authentication (Email OTP)              ║
║   ✅ Access Control Matrix                                ║
║   ✅ AES/RSA/Hybrid Encryption                            ║
║   ✅ Digital Signatures                                   ║
║   ✅ QR Code Generation                                   ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
    """)
    
    app.run(host='0.0.0.0', port=port, debug=debug)
