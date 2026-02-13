import base64
import qrcode
from io import BytesIO
from PIL import Image

class Base64Encoder:
    """Base64 encoding and decoding"""
    
    @staticmethod
    def encode(data):
        """Encode data to Base64"""
        try:
            encoded = base64.b64encode(data.encode('utf-8')).decode('utf-8')
            return {
                'success': True,
                'encoded': encoded
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def decode(encoded_data):
        """Decode Base64 data"""
        try:
            decoded = base64.b64decode(encoded_data).decode('utf-8')
            return {
                'success': True,
                'decoded': decoded
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}

class QRCodeGenerator:
    """QR Code generation with customization"""
    
    @staticmethod
    def generate(data, size=300, error_correction='M', dark_color='#000000', light_color='#FFFFFF'):
        """Generate QR code"""
        try:
            # Map error correction levels
            error_map = {
                'L': qrcode.constants.ERROR_CORRECT_L,
                'M': qrcode.constants.ERROR_CORRECT_M,
                'Q': qrcode.constants.ERROR_CORRECT_Q,
                'H': qrcode.constants.ERROR_CORRECT_H
            }
            
            qr = qrcode.QRCode(
                version=None,
                error_correction=error_map.get(error_correction, qrcode.constants.ERROR_CORRECT_M),
                box_size=10,
                border=4,
            )
            
            qr.add_data(data)
            qr.make(fit=True)
            
            # Create image
            img = qr.make_image(fill_color=dark_color, back_color=light_color)
            
            # Resize to requested size
            img = img.resize((size, size), Image.Resampling.LANCZOS)
            
            # Convert to base64
            buffered = BytesIO()
            img.save(buffered, format="PNG")
            img_str = base64.b64encode(buffered.getvalue()).decode('utf-8')
            
            return {
                'success': True,
                'qrCode': f'data:image/png;base64,{img_str}'
            }
        
        except Exception as e:
            print(f'QR Generation Error: {e}')
            import traceback
            traceback.print_exc()
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def generate_auth_qr(user_id, username, token):
        """Generate authentication QR code"""
        try:
            auth_data = f'AUTH:{user_id}:{username}:{token}'
            return QRCodeGenerator.generate(auth_data)
        except Exception as e:
            return {'success': False, 'message': str(e)}

class HexEncoder:
    """Hexadecimal encoding and decoding"""
    
    @staticmethod
    def encode(data):
        """Encode data to hexadecimal"""
        try:
            encoded = data.encode('utf-8').hex()
            return {
                'success': True,
                'encoded': encoded
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
    
    @staticmethod
    def decode(hex_data):
        """Decode hexadecimal data"""
        try:
            decoded = bytes.fromhex(hex_data).decode('utf-8')
            return {
                'success': True,
                'decoded': decoded
            }
        except Exception as e:
            return {'success': False, 'message': str(e)}
