import requests
import json
import sys

def test_upload(apk_file_path):
    """Test the /upload endpoint with an APK file"""
    
    # Check if file exists
    try:
        with open(apk_file_path, 'rb') as f:
            files = {'apk': (apk_file_path, f, 'application/vnd.android.package-archive')}
            
            print(f"🚀 Uploading {apk_file_path} to APK Analyzer...")
            
            # Make request to /upload endpoint
            response = requests.post('http://localhost:8000/upload', files=files)
            
            if response.status_code == 200:
                result = response.json()
                print("✅ Upload and analysis successful!")
                print("\n" + "="*60)
                print("📊 ANALYSIS RESULTS")
                print("="*60)
                
                # Pretty print the JSON response
                print(json.dumps(result, indent=2, default=str))
                
                # Also save to file for inspection
                with open('analysis_result.json', 'w') as f:
                    json.dump(result, f, indent=2, default=str)
                print(f"\n💾 Results saved to 'analysis_result.json'")
                
            else:
                print(f"❌ Error: {response.status_code}")
                print(f"Response: {response.text}")
                
    except FileNotFoundError:
        print(f"❌ File not found: {apk_file_path}")
    except Exception as e:
        print(f"❌ Error: {str(e)}")

def test_health():
    """Test the health endpoint"""
    try:
        response = requests.get('http://localhost:8000/health')
        if response.status_code == 200:
            print("✅ API is healthy!")
            print(f"Response: {response.json()}")
        else:
            print(f"❌ Health check failed: {response.status_code}")
    except Exception as e:
        print(f"❌ Cannot connect to API: {str(e)}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python test_api.py <apk_file_path>")
        print("Example: python test_api.py app.apk")
        sys.exit(1)
    
    apk_file = sys.argv[1]
    
    # First check if API is running
    print("🔍 Checking API health...")
    test_health()
    print()
    
    # Then test upload
    test_upload(apk_file)
