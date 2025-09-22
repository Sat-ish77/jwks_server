import time
import uuid
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import base64
import json

class KeyManager:
    """Manages RSA key pairs with expiration and kid (key ID) assignment"""
    
    def __init__(self):
        self.keys = []
        self.generate_initial_keys()
    
    def generate_rsa_keypair(self, key_size=2048):
        """
        Generate an RSA key pair
        
        Args:
            key_size (int): Size of the RSA key in bits
            
        Returns:
            tuple: (private_key, public_key) cryptography objects
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
        public_key = private_key.public_key()
        return private_key, public_key
    
    def generate_initial_keys(self):
        """Generate initial key pairs - one valid, one expired"""
        current_time = int(time.time())
        
        # Generate valid key (expires in 1 hour)
        private_key, public_key = self.generate_rsa_keypair()
        valid_key = {
            'kid': str(uuid.uuid4()),
            'private_key': private_key,
            'public_key': public_key,
            'expiry': current_time + 3600,  # 1 hour from now
            'algorithm': 'RS256'
        }
        self.keys.append(valid_key)
        
        # Generate expired key (expired 1 hour ago)
        private_key, public_key = self.generate_rsa_keypair()
        expired_key = {
            'kid': str(uuid.uuid4()),
            'private_key': private_key,
            'public_key': public_key,
            'expiry': current_time - 3600,  # 1 hour ago
            'algorithm': 'RS256'
        }
        self.keys.append(expired_key)
    
    def get_valid_keys(self):
        """Return only non-expired keys"""
        current_time = int(time.time())
        return [key for key in self.keys if key['expiry'] > current_time]
    
    def get_expired_key(self):
        """Return an expired key for testing purposes"""
        current_time = int(time.time())
        expired_keys = [key for key in self.keys if key['expiry'] <= current_time]
        return expired_keys[0] if expired_keys else None
    
    def get_key_by_kid(self, kid):
        """Get a specific key by its kid"""
        for key in self.keys:
            if key['kid'] == kid:
                return key
        return None
    
    def public_key_to_jwk(self, key):
        """
        Convert a public key to JWK (JSON Web Key) format
        
        Args:
            key (dict): Key dictionary containing public_key and kid
            
        Returns:
            dict: JWK representation
        """
        public_key = key['public_key']
        public_numbers = public_key.public_numbers()
        
        # Convert to base64url encoding
        def int_to_base64url(num):
            """Convert integer to base64url-encoded string"""
            # Calculate the number of bytes needed
            byte_length = (num.bit_length() + 7) // 8
            # Convert to bytes
            num_bytes = num.to_bytes(byte_length, byteorder='big')
            # Encode to base64url
            return base64.urlsafe_b64encode(num_bytes).decode('utf-8').rstrip('=')
        
        return {
            'kty': 'RSA',
            'kid': key['kid'],
            'use': 'sig',
            'alg': key['algorithm'],
            'n': int_to_base64url(public_numbers.n),
            'e': int_to_base64url(public_numbers.e)
        }
    
    def get_jwks(self):
        """
        Get JWKS (JSON Web Key Set) containing only valid keys
        
        Returns:
            dict: JWKS format with valid public keys
        """
        valid_keys = self.get_valid_keys()
        jwks = {
            'keys': [self.public_key_to_jwk(key) for key in valid_keys]
        }
        return jwks
    
    def get_signing_key(self, use_expired=False):
        """
        Get a key for signing JWTs
        
        Args:
            use_expired (bool): Whether to use an expired key
            
        Returns:
            dict: Key dictionary or None
        """
        if use_expired:
            return self.get_expired_key()
        else:
            valid_keys = self.get_valid_keys()
            return valid_keys[0] if valid_keys else None