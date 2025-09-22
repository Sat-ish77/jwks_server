#!/usr/bin/env python3
"""
Test suite for JWKS Server
Comprehensive tests to achieve >80% code coverage
"""

import pytest
import json
import jwt
import time
from app import app
from key_manager import KeyManager

class TestJWKSServer:
    
    @pytest.fixture
    def client(self):
        """Create a test client"""
        app.config['TESTING'] = True
        with app.test_client() as client:
            yield client
    
    @pytest.fixture
    def key_manager(self):
        """Create a test key manager"""
        return KeyManager()
    
    def test_jwks_endpoint_returns_valid_keys_only(self, client):
        """Test that JWKS endpoint returns only non-expired keys"""
        response = client.get('/.well-known/jwks.json')
        
        assert response.status_code == 200
        data = json.loads(response.data)
        
        # Should have keys array
        assert 'keys' in data
        assert isinstance(data['keys'], list)
        
        # Should have at least one valid key
        assert len(data['keys']) >= 1
        
        # Each key should have required JWK fields
        for key in data['keys']:
            assert 'kty' in key
            assert 'kid' in key
            assert 'use' in key
            assert 'alg' in key
            assert 'n' in key
            assert 'e' in key
            assert key['kty'] == 'RSA'
    
    def test_auth_endpoint_returns_valid_jwt(self, client):
        """Test that auth endpoint returns a valid JWT"""
        response = client.post('/auth')
        
        assert response.status_code == 200
        data = json.loads(response.data)
        
        assert 'token' in data
        token = data['token']
        
        # Decode without verification to check structure
        decoded = jwt.decode(token, options={"verify_signature": False})
        
        # Check payload structure
        assert 'user' in decoded
        assert 'iat' in decoded
        assert 'exp' in decoded
        assert decoded['user'] == 'sampleUser'
        
        # Check header has kid
        header = jwt.get_unverified_header(token)
        assert 'kid' in header
        assert 'alg' in header
    
    def test_auth_endpoint_with_expired_parameter(self, client):
        """Test auth endpoint with expired query parameter"""
        response = client.post('/auth?expired')
        
        assert response.status_code == 200
        data = json.loads(response.data)
        
        assert 'token' in data
        token = data['token']
        
        # Decode without verification
        decoded = jwt.decode(token, options={"verify_signature": False})
        header = jwt.get_unverified_header(token)
        
        # Should still have required fields
        assert 'user' in decoded
        assert 'kid' in header
        
        # Check if token is expired
        current_time = int(time.time())
        assert decoded['exp'] < current_time
    
    def test_invalid_endpoints_return_404(self, client):
        """Test that invalid endpoints return 404"""
        response = client.get('/invalid-endpoint')
        assert response.status_code == 404
        
        data = json.loads(response.data)
        assert 'error' in data
    
    def test_wrong_http_methods(self, client):
        """Test wrong HTTP methods return 405"""
        # POST to JWKS endpoint (should be GET only)
        response = client.post('/.well-known/jwks.json')
        assert response.status_code == 405
        
        # GET to auth endpoint (should be POST only)
        response = client.get('/auth')
        assert response.status_code == 405
    
    def test_health_endpoint(self, client):
        """Test health check endpoint"""
        response = client.get('/health')
        
        assert response.status_code == 200
        data = json.loads(response.data)
        
        assert 'status' in data
        assert 'timestamp' in data
        assert data['status'] == 'healthy'

class TestKeyManager:
    
    def test_key_manager_initialization(self):
        """Test that KeyManager initializes with proper keys"""
        km = KeyManager()
        
        # Should have both valid and expired keys
        assert len(km.keys) >= 2
        
        # Should have at least one valid key
        valid_keys = km.get_valid_keys()
        assert len(valid_keys) >= 1
        
        # Should have at least one expired key
        expired_key = km.get_expired_key()
        assert expired_key is not None
    
    def test_rsa_key_generation(self):
        """Test RSA key pair generation"""
        km = KeyManager()
        private_key, public_key = km.generate_rsa_keypair()
        
        # Keys should not be None
        assert private_key is not None
        assert public_key is not None
        
        # Should be able to get public numbers
        public_numbers = public_key.public_numbers()
        assert public_numbers.n is not None
        assert public_numbers.e is not None
    
    def test_jwk_conversion(self):
        """Test conversion of public key to JWK format"""
        km = KeyManager()
        key = km.keys[0]  # Get first key
        
        jwk = km.public_key_to_jwk(key)
        
        # Check JWK format
        assert jwk['kty'] == 'RSA'
        assert 'kid' in jwk
        assert 'n' in jwk
        assert 'e' in jwk
        assert jwk['use'] == 'sig'
        assert jwk['alg'] == 'RS256'
    
    def test_get_valid_keys_excludes_expired(self):
        """Test that get_valid_keys excludes expired keys"""
        km = KeyManager()
        
        all_keys = km.keys
        valid_keys = km.get_valid_keys()
        
        # Valid keys should be fewer than all keys (due to expired ones)
        assert len(valid_keys) <= len(all_keys)
        
        # All returned keys should be valid (not expired)
        current_time = int(time.time())
        for key in valid_keys:
            assert key['expiry'] > current_time
    
    def test_get_key_by_kid(self):
        """Test retrieval of key by kid"""
        km = KeyManager()
        
        # Get a key and its kid
        test_key = km.keys[0]
        test_kid = test_key['kid']
        
        # Retrieve by kid
        retrieved_key = km.get_key_by_kid(test_kid)
        
        assert retrieved_key is not None
        assert retrieved_key['kid'] == test_kid
        assert retrieved_key == test_key
    
    def test_get_key_by_invalid_kid(self):
        """Test retrieval with invalid kid returns None"""
        km = KeyManager()
        
        invalid_key = km.get_key_by_kid('invalid-kid-123')
        assert invalid_key is None
    
    def test_jwks_format(self):
        """Test JWKS format compliance"""
        km = KeyManager()
        jwks = km.get_jwks()
        
        # Should have keys array
        assert 'keys' in jwks
        assert isinstance(jwks['keys'], list)
        
        # Each key should be valid JWK
        for key in jwks['keys']:
            assert 'kty' in key
            assert 'kid' in key
            assert key['kty'] == 'RSA'
    
    def test_signing_key_selection(self):
        """Test signing key selection logic"""
        km = KeyManager()
        
        # Test valid key selection
        valid_key = km.get_signing_key(use_expired=False)
        assert valid_key is not None
        assert valid_key['expiry'] > int(time.time())
        
        # Test expired key selection
        expired_key = km.get_signing_key(use_expired=True)
        assert expired_key is not None
        assert expired_key['expiry'] <= int(time.time())

if __name__ == '__main__':
    # Run tests with coverage
    pytest.main([
        '--cov=app',
        '--cov=key_manager', 
        '--cov-report=html',
        '--cov-report=term-missing',
        '--cov-fail-under=80',
        '-v'
    ])