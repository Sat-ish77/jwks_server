#!/usr/bin/env python3
"""
JWKS Server Implementation
A RESTful server that provides JSON Web Key Set (JWKS) endpoints
and JWT authentication with support for expired keys.
"""

from flask import Flask, request, jsonify
import jwt
import time
import json
from key_manager import KeyManager

# Initialize Flask app
app = Flask(__name__)

# Initialize key manager
key_manager = KeyManager()

@app.route('/.well-known/jwks.json', methods=['GET'])
def jwks():
    """
    JWKS endpoint - serves public keys in JWKS format
    Only returns non-expired keys
    
    Returns:
        JSON: JWKS format containing valid public keys
    """
    try:
        jwks_data = key_manager.get_jwks()
        return jsonify(jwks_data), 200
    except Exception as e:
        return jsonify({'error': 'Failed to retrieve JWKS'}), 500

@app.route('/auth', methods=['POST'])
def authenticate():
    """
    Authentication endpoint - issues JWTs
    
    Query Parameters:
        expired (optional): If present, issue JWT with expired key
        
    Returns:
        JSON: JWT token
    """
    try:
        # Check if expired parameter is present
        use_expired = 'expired' in request.args
        
        # Get appropriate signing key
        signing_key = key_manager.get_signing_key(use_expired=use_expired)
        
        if not signing_key:
            return jsonify({'error': 'No suitable key available'}), 500
        
        # JWT payload
        current_time = int(time.time())
        payload = {
            'user': 'sampleUser',  # Mock user
            'iat': current_time,   # Issued at
            'exp': signing_key['expiry'] if use_expired else current_time + 3600  # Expires
        }
        
        # JWT header with kid
        headers = {
            'kid': signing_key['kid']
        }
        
        # Sign the JWT
        token = jwt.encode(
            payload=payload,
            key=signing_key['private_key'],
            algorithm=signing_key['algorithm'],
            headers=headers
        )
        
        return jsonify({'token': token}), 200
        
    except Exception as e:
        return jsonify({'error': f'Authentication failed: {str(e)}'}), 500

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({'status': 'healthy', 'timestamp': int(time.time())}), 200

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(405)
def method_not_allowed(error):
    """Handle 405 errors"""
    return jsonify({'error': 'Method not allowed'}), 405

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    print("Starting JWKS Server on port 8080...")
    print("Available endpoints:")
    print("  GET  /.well-known/jwks.json - JWKS endpoint")
    print("  POST /auth                   - Authentication endpoint")
    print("  POST /auth?expired           - Authentication with expired key")
    print("  GET  /health                 - Health check")
    
    # Run the server
    app.run(host='0.0.0.0', port=8080, debug=True)