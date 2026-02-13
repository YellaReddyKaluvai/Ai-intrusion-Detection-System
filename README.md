# 🛡️ AI Intrusion Detection System

A next-generation, AI-powered intrusion detection system with comprehensive security features including NIST-compliant authentication, advanced encryption, and real-time threat monitoring.

![Security Rating](https://img.shields.io/badge/Security-8.5%2F10-brightgreen)
![NIST Compliant](https://img.shields.io/badge/NIST-SP%20800--63--2-blue)
![Encryption](https://img.shields.io/badge/Encryption-AES--256%20%7C%20RSA--2048-red)

## 🌟 Features

### 🔐 Authentication (NIST SP 800-63-2 Compliant)
- **Single-Factor Authentication:** Username/password with strong password requirements
- **Multi-Factor Authentication:** Email-based OTP verification (6-digit code, 5-minute expiry)
- **Security Features:**
  - Bcrypt password hashing (cost factor 12)
  - Account lockout after 5 failed attempts
  - Session management with JWT tokens
  - Automatic salt generation

### 🛡️ Authorization & Access Control
- **Access Control Matrix (ACM)** with 3 subjects and 3 objects:
  - **Subjects:** Admin, Security Analyst, User
  - **Objects:** Threat Logs, System Config, Reports
  - **Permissions:** Read, Write, Execute, Delete
- **Role-Based Access Control (RBAC)**
- Programmatic permission enforcement on all endpoints
- Comprehensive audit logging

### 🔒 Encryption
- **AES-256-GCM:** Symmetric encryption with authenticated encryption mode
- **RSA-2048:** Asymmetric encryption with public/private key pairs
- **Hybrid Encryption:** Combines AES and RSA for efficient large data encryption
- **Diffie-Hellman Key Exchange:** Secure key exchange between parties
- **PBKDF2:** Secure key derivation from passwords

### ✍️ Hashing & Digital Signatures
- **Password Hashing:** Bcrypt with automatic salt generation
- **SHA-256 Hashing:** Cryptographic hash function with optional salt
- **Digital Signatures:** RSA-based signatures for data integrity
- **Timestamped Signatures:** Non-repudiation with timestamp inclusion
- **HMAC:** Hash-based message authentication codes

### 📱 Encoding & QR Codes
- **Base64 Encoding/Decoding:** Text and binary data support
- **QR Code Generation:** 
  - Authentication QR codes
  - Encrypted data QR codes
  - Customizable colors and size
  - Multiple error correction levels

### 📊 Real-Time Monitoring
- Live threat detection feed
- Threat severity classification (Critical, High, Medium, Low)
- Real-time statistics dashboard
- Intrusion log management

## 🎨 User Interface

The application features a **futuristic, premium UI** with:
- 🌌 **Glassmorphism effects** with backdrop blur
- 🌃 **Dark mode** with cyberpunk aesthetics
- 🌈 **Vibrant gradients** (cyan to purple, pink to orange)
- ✨ **Smooth animations** and micro-interactions
- 📱 **Responsive design** for all devices
- 🎭 **Custom scrollbar** and loading animations

## 🚀 Getting Started

### Prerequisites
- Node.js (v14 or higher)
- SMTP server for email OTP (Gmail recommended)

**Note:** SQLite database is included - no separate database installation required!

### Installation

1. **Clone the repository:**
```bash
git clone <repository-url>
cd Ai_IntrusionDetection_System
```

2. **Install dependencies:**
```bash
npm install
```

3. **Configure environment variables:**
```bash
cp .env.example .env
```

Edit `.env` with your configuration:
```env
# Server Configuration
PORT=3000
NODE_ENV=development

# JWT Secret
JWT_SECRET=your_super_secret_jwt_key

# Email Configuration (for OTP)
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USER=your_email@gmail.com
EMAIL_PASSWORD=your_app_password

# Session Secret
SESSION_SECRET=your_session_secret_key
```

4. **Start the server:**
```bash
npm start
```

The database will be automatically created in the `data/` folder on first run.

5. **Access the application:**
Open your browser and navigate to `http://localhost:3000`

## 📖 Usage

### User Registration
1. Navigate to `/register.html`
2. Fill in username, email, and password
3. Password must meet requirements:
   - At least 8 characters
   - One uppercase letter
   - One lowercase letter
   - One number
   - One special character
4. Select account type (User, Security Analyst, or Admin)
5. Click "Create Account"

### Login with MFA
1. Navigate to `/login.html`
2. Enter username/email and password
3. Check your email for the 6-digit OTP code
4. Enter the OTP code to complete authentication
5. You'll be redirected to the dashboard

### Dashboard
- View real-time threat feed
- Monitor system statistics
- Access quick actions for encryption and QR generation
- Generate authentication QR codes

### Encryption Tools
- **AES Encryption:** Encrypt/decrypt text with password
- **RSA Encryption:** Generate key pairs and encrypt/decrypt messages
- **Hybrid Encryption:** Efficient encryption for large data
- **Digital Signatures:** Sign and verify data integrity
- **Hashing:** Generate SHA-256 hashes with optional salt
- **Base64 Encoding:** Encode/decode text in Base64 format

### QR Code Generator
- Generate QR codes for plain text, URLs, or encrypted data
- Customize colors, size, and error correction level
- Download generated QR codes as PNG images

### Admin Panel (Admin Only)
- View and manage Access Control Matrix
- Manage user accounts and roles
- View audit logs of all system activities

## 🏗️ Project Structure

```
Ai_IntrusionDetection_System/
├── config/
│   └── database.js          # Database connection configuration
├── database/
│   └── schema.sql           # Database schema and initial data
├── docs/
│   └── SECURITY.md          # Security documentation
├── modules/
│   ├── auth/
│   │   ├── authentication.js  # Authentication logic
│   │   └── authorization.js   # Authorization and ACM
│   ├── crypto/
│   │   ├── encryption.js      # Encryption modules
│   │   └── hashing.js         # Hashing and signatures
│   └── encoding/
│       └── encoder.js         # Encoding and QR generation
├── public/
│   ├── css/
│   │   └── styles.css         # Futuristic UI styles
│   ├── index.html             # Landing page
│   ├── login.html             # Login page
│   ├── register.html          # Registration page
│   ├── dashboard.html         # Main dashboard
│   ├── encryption.html        # Encryption tools
│   ├── qr-generator.html      # QR code generator
│   └── admin.html             # Admin panel
├── routes/
│   ├── auth.js                # Authentication routes
│   ├── crypto.js              # Cryptography routes
│   ├── intrusion.js           # Intrusion detection routes
│   └── admin.js               # Admin routes
├── .env.example               # Environment variables template
├── .gitignore                 # Git ignore file
├── package.json               # Node.js dependencies
├── server.js                  # Main Express server
└── README.md                  # This file
```

## 🔒 Security Features

### Access Control Matrix

| Subject / Object | Threat Logs | System Config | Reports |
|-----------------|-------------|---------------|---------|
| **Admin** | ✓ Read, Write, Delete | ✓ Read, Write | ✓ Read, Write, Delete |
| **Security Analyst** | ✓ Read, Write | ✓ Read | ✓ Read, Write |
| **User** | ✓ Read | ✗ | ✓ Read |

### Security Ratings

- **Authentication Security:** 9/10
- **Authorization Security:** 9/10
- **Encryption Security:** 10/10
- **Data Integrity:** 9/10
- **Overall Security:** 8.5/10

See [SECURITY.md](docs/SECURITY.md) for detailed security documentation.

## 🛠️ Technologies Used

### Backend
- **Node.js** - JavaScript runtime
- **Express.js** - Web framework
- **SQLite** - Lightweight embedded database
- **bcrypt** - Password hashing
- **jsonwebtoken** - JWT token generation
- **nodemailer** - Email OTP delivery
- **qrcode** - QR code generation

### Frontend
- **HTML5** - Structure
- **CSS3** - Styling with glassmorphism
- **JavaScript (ES6+)** - Interactivity
- **Google Fonts** - Typography (Inter, Orbitron)

### Security
- **Helmet.js** - Security headers
- **express-rate-limit** - Rate limiting
- **CORS** - Cross-origin resource sharing

## 📊 API Endpoints

### Authentication
- `POST /api/auth/register` - Register new user
- `POST /api/auth/login` - Login with credentials
- `POST /api/auth/verify-otp` - Verify OTP for MFA
- `GET /api/auth/me` - Get current user info
- `GET /api/auth/qr-code` - Generate auth QR code

### Cryptography
- `POST /api/crypto/aes/encrypt` - AES encryption
- `POST /api/crypto/aes/decrypt` - AES decryption
- `GET /api/crypto/rsa/generate-keys` - Generate RSA keys
- `POST /api/crypto/rsa/encrypt` - RSA encryption
- `POST /api/crypto/rsa/decrypt` - RSA decryption
- `POST /api/crypto/hybrid/encrypt` - Hybrid encryption
- `POST /api/crypto/hybrid/decrypt` - Hybrid decryption
- `POST /api/crypto/sign` - Create digital signature
- `POST /api/crypto/verify-signature` - Verify signature
- `POST /api/crypto/hash` - Generate hash
- `POST /api/crypto/base64/encode` - Base64 encode
- `POST /api/crypto/base64/decode` - Base64 decode
- `POST /api/crypto/qr/generate` - Generate QR code

### Intrusion Detection
- `GET /api/intrusion/logs` - Get intrusion logs
- `GET /api/intrusion/stats` - Get statistics
- `POST /api/intrusion/logs` - Create new log
- `PATCH /api/intrusion/logs/:id` - Update log
- `DELETE /api/intrusion/logs/:id` - Delete log

### Admin
- `GET /api/admin/acm` - Get Access Control Matrix
- `PATCH /api/admin/acm/permission` - Update permission
- `GET /api/admin/users` - Get all users
- `PATCH /api/admin/users/:id/role` - Update user role
- `GET /api/admin/audit-logs` - Get audit logs
- `GET /api/admin/stats` - Get system statistics

## 🎯 Project Requirements Compliance

✅ **NIST SP 800-63-2 Authentication:** Fully implemented with single and multi-factor authentication

✅ **Access Control Matrix:** Implemented with 3 subjects (Admin, Security Analyst, User) and 3 objects (Threat Logs, System Config, Reports)

✅ **Encryption:** AES-256, RSA-2048, and hybrid encryption with Diffie-Hellman key exchange

✅ **Hashing & Digital Signatures:** Bcrypt with salt, SHA-256, and RSA-based digital signatures

✅ **Encoding:** Base64 encoding/decoding and QR code generation

✅ **Security Documentation:** Comprehensive documentation of security levels, risks, and possible attacks

## 🤝 Contributing

This is an academic project. For improvements or bug fixes, please create an issue or pull request.

## 📄 License

This project is created for educational purposes as part of a security course assignment.

## 👨‍💻 Author

Created as part of the Security Concepts Implementation project.

## 🙏 Acknowledgments

- NIST for authentication guidelines
- Node.js and Express.js communities
- Open-source cryptography libraries

---

**⚠️ Important:** This application is designed for educational purposes. For production deployment, additional security hardening is required, including HTTPS enforcement, enhanced CSRF protection, and comprehensive input sanitization. See [SECURITY.md](docs/SECURITY.md) for recommendations.
