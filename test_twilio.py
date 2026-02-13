import os
from dotenv import load_dotenv
from twilio.rest import Client

# Load environment variables
load_dotenv()

account_sid = os.getenv('TWILIO_ACCOUNT_SID')
auth_token = os.getenv('TWILIO_AUTH_TOKEN')
from_number = os.getenv('TWILIO_PHONE_NUMBER')
to_number = '+919392645114'

print("="*50)
print("TWILIO SMS TEST")
print("="*50)
print(f"Account SID: {account_sid}")
print(f"Auth Token: {auth_token[:10]}...")
print(f"From Number: {from_number}")
print(f"To Number: {to_number}")
print()

try:
    client = Client(account_sid, auth_token)
    
    print("Attempting to send test SMS...")
    message = client.messages.create(
        body="🔐 Test SMS from AI IDS: Your OTP is 123456",
        from_=from_number,
        to=to_number
    )
    
    print(f"✅ SMS SENT SUCCESSFULLY!")
    print(f"Message SID: {message.sid}")
    print(f"Status: {message.status}")
    print(f"To: {message.to}")
    print(f"From: {message.from_}")
    
except Exception as e:
    print(f"❌ SMS FAILED!")
    print(f"Error: {e}")
    import traceback
    traceback.print_exc()
