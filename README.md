# APK Analyzer Backend Servi
A production-ready backend service for analyzing APK files to detect fake/malicious applications using static analysis, behavioral patterns, trust verification, and machine learning.

## 🚀 Features

- **Multi-Modal Analysis**: Combines static, behavioral, and trust verification
- **Enhanced Trust Verification**: Multi-layer security with certificate, hash, signature, and behavioral analysis
- **Context-Aware Permissions**: Analyzes permissions based on app context to reduce false positives
- **Confidence ML Scoring**: Provides confidence levels and uncertainty quantification
- **RESTful API**: Clean JSON responses for easy integration
- **Production Ready**: Docker support, health checks, and proper error handling

## 📋 Requirements

- Python 3.9+
- androguard
- FastAPI
- SQLAlchemy
- cryptography

## 🛠️ Installation

### Local Setup

1. **Clone and install dependencies:**
```bash
git clone <repository>
cd Fakeapk
pip install -r requirements.txt
```

2. **Start the server:**
```bash
python start_server.py
```

### Docker Setup

1. **Build and run with Docker Compose:**
```bash
docker-compose up --build
```

2. **Or build manually:**
```bash
docker build -t apk-analyzer .
docker run -p 8000:8000 apk-analyzer
```

## 🌐 API Endpoints

### Health Check
```
GET /health
```
Returns service status and configuration.

### Upload and Analyze APK
```
POST /upload
Content-Type: multipart/form-data
Body: apk file
```
Uploads an APK file and returns comprehensive analysis results.

### Get Analysis Result
```
GET /result/{job_id}
```
Retrieves analysis results for a specific job ID.

## 📊 API Response Format

The `/upload` endpoint returns a comprehensive JSON response:

```json
{
  "job_id": "uuid",
  "status": "complete",
  "timestamp": "2024-01-01T00:00:00",
  "analysis_summary": {
    "status": "complete",
    "final_verdict": "APPROVED",
    "confidence": "medium",
    "risk_level": "MINIMAL"
  },
  "trust_verification": {
    "is_trusted": true,
    "verdict": "genuine",
    "app_name": "App Name",
    "trust_score": 0.8,
    "verification_layers": {...}
  },
  "risk_assessment": {...},
  "consensus_analysis": {...},
  "behavioral_analysis": {...},
  "static_analysis": {...},
  "ml_analysis": {...},
  "recommendations": {...}
}
```

## 🔧 Usage Examples

### Python Client

```python
import requests

# Upload APK for analysis
with open('app.apk', 'rb') as f:
    files = {'apk': ('app.apk', f, 'application/vnd.android.package-archive')}
    response = requests.post('http://localhost:8000/upload', files=files)
    
if response.status_code == 200:
    result = response.json()
    print(f"Verdict: {result['analysis_summary']['final_verdict']}")
    print(f"Risk Level: {result['analysis_summary']['risk_level']}")
```

### cURL Example

```bash
curl -X POST "http://localhost:8000/upload" \
     -H "Content-Type: multipart/form-data" \
     -F "apk=@app.apk"
```

### Test Script

Use the included test script:
```bash
python test_api.py app.apk
```

## 🐳 Deployment

### Environment Variables

- `HOST`: Server host (default: 0.0.0.0)
- `PORT`: Server port (default: 8000)
- `WORKERS`: Number of worker processes (default: 1)
- `ENVIRONMENT`: Environment mode (default: development)

### Production Deployment

1. **Using Docker Compose:**
```bash
docker-compose --profile production up -d
```

2. **Manual Production Setup:**
```bash
# Set environment
export ENVIRONMENT=production
export WORKERS=4

# Start server
python start_server.py
```

3. **Behind Reverse Proxy (Nginx):**
```bash
# Copy nginx.conf to your nginx configuration
# Restart nginx
sudo systemctl restart nginx
```

## 📁 Project Structure

```
Fakeapk/
├── api/
│   └── main.py              # FastAPI application
├── analyzer/
│   └── static.py            # APK analysis engine
├── model/
│   └── model.py             # ML scoring model
├── worker/
│   └── shared/
│       ├── db.py            # Database models
│       └── local_storage.py # File storage
├── start_server.py          # Production server startup
├── test_api.py             # API testing client
├── Dockerfile              # Docker configuration
├── docker-compose.yml      # Docker Compose setup
└── requirements.txt        # Python dependencies
```

## 🔍 Analysis Components

### 1. Trust Verification
- **Certificate Layer**: Validates against trusted app allowlist
- **Hash Layer**: Verifies APK integrity
- **Signature Layer**: Checks certificate signing
- **Behavioral Layer**: Analyzes permission patterns

### 2. Static Analysis
- APK metadata extraction
- Permission analysis
- Certificate examination
- Native library detection
- Suspicious string analysis

### 3. Behavioral Analysis
- Attack vector detection
- Component behavior analysis
- Permission clustering
- Risk pattern identification

### 4. Consensus Analysis
- Multi-method scoring
- Weighted risk calculation
- Confidence assessment
- Final verdict determination

## 🚨 Security Features

- **Trusted App Allowlist**: Pre-verified legitimate applications
- **Context-Aware Analysis**: Reduces false positives
- **Multi-Layer Verification**: Comprehensive security checks
- **Confidence Scoring**: Quantifies analysis reliability

## 📈 Performance

- **Analysis Time**: Typically 2-5 seconds per APK
- **Concurrent Requests**: Supports multiple simultaneous uploads
- **Memory Usage**: ~100-200MB per analysis
- **Storage**: Temporary file cleanup after analysis

## 🐛 Troubleshooting

### Common Issues

1. **Port Already in Use:**
```bash
# Check what's using port 8000
netstat -tulpn | grep :8000
# Kill process or change port
export PORT=8001
```

2. **Dependencies Missing:**
```bash
pip install -r requirements.txt
```

3. **Permission Errors:**
```bash
# Ensure uploads directory is writable
chmod 755 uploads/
```

### Logs

Check logs in the `logs/` directory or Docker logs:
```bash
docker-compose logs apk-analyzer
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License.

## 🆘 Support

For issues and questions:
1. Check the troubleshooting section
2. Review API documentation at `/docs`
3. Open an issue on GitHub
