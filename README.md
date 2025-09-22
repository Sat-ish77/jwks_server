# JWKS Server

A RESTful JSON Web Key Set (JWKS) server implementation that provides public keys for JWT verification with support for key expiration and rotation.

## Features

- **JWKS Endpoint**: Serves public keys in standard JWKS format
- **JWT Authentication**: Issues signed JWTs with proper kid headers  
- **Key Expiration**: Manages expired keys for enhanced security
- **REST API**: Proper HTTP methods and status codes
- **Test Coverage**: Comprehensive test suite with >80% coverage

## API Endpoints

### GET `/.well-known/jwks.json`
Returns the JSON Web Key Set containing only valid (non-expired) public keys.

**Response Example:**
```json
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "abc123...",
      "use": "sig",
      "alg": "RS256", 
      "n": "base64url-encoded-modulus",
      "e": "base64url-encoded-exponent"
    }
  ]
}
```

### POST `/auth`
Issues a signed JWT for authentication.

**Query Parameters:**
- `expired` (optional): If present, issues JWT signed with expired key

**Response Example:**
```json
{
  "token": "eyJhbGciOiJSUzI1NiIs..."
}
```

### GET `/health`
Health check endpoint.

## Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone <your-repo-url>
   cd jwks-server
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Run the server:**
   ```bash
   python app.py
   ```
   
   Server will start on `http://localhost:8080`

## Running Tests

### Run all tests:
```bash
python -m pytest
```

### Run with coverage report:
```bash
python -m pytest --cov=app --cov=key_manager --cov-report=html --cov-report=term-missing
```

### Run the test client:
Download the provided test client and run:
```bash
python test_client.py
```

## Project Structure

```
jwks-server/
├── app.py              # Main Flask server
├── key_manager.py      # RSA key generation and management  
├── test_server.py      # Test suite
├── requirements.txt    # Python dependencies
├── README.md          # This file
└── screenshots/       # Test screenshots for submission
```

## Technical Implementation

### Key Management
- Generates RSA key pairs (2048-bit) with unique identifiers (kid)
- Associates expiration timestamps with each key
- Automatically creates both valid and expired keys for testing

### Security Features
- Only serves non-expired keys via JWKS endpoint
- Proper JWT signing with RSA-256 algorithm
- Includes kid in JWT headers for key identification
- Mock authentication (educational purposes only)

### REST API Compliance
- Correct HTTP methods and status codes
- JSON responses with appropriate error handling
- Standard JWKS format compliance

## Code Quality
- Comprehensive documentation and comments
- Error handling for edge cases  
- Modular design with separation of concerns
- PEP 8 compliant code formatting

## Testing
- Unit tests for all major components
- Integration tests for API endpoints
- Edge case and error condition testing
- >80% code coverage requirement met

---

## Acknowledgments

Initial project structure, core implementation patterns, and error handling approaches were developed with assistance from Claude AI (Anthropic). The foundational code architecture, RSA key management logic, and comprehensive testing framework were collaboratively designed to meet the JWKS server requirements.

All code has been reviewed, tested, and validated for functionality and compliance with project specifications.