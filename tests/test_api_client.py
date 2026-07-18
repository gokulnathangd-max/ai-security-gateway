import urllib.request
import json

def test_api():
    print("--- Verifying API health endpoint ---")
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/health") as response:
            print("Health:", response.read().decode())
    except Exception as e:
        print("Health check failed:", e)
        return

    print("\n--- Submitting vulnerable source payload to API ---")
    payload = {
        "filename": "db_service.py",
        "source_code": (
            "def query_db(cursor, val):\n"
            "    query = \"SELECT * FROM data WHERE key = '%s'\" % val\n"
            "    cursor.execute(query)\n"
        )
    }
    
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        "http://127.0.0.1:8000/api/v1/scan",
        data=data,
        headers={"Content-Type": "application/json"}
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            res_data = json.loads(response.read().decode())
            print("Scan Response:")
            print(json.dumps(res_data, indent=2))
    except Exception as e:
        print("Scan request failed:", e)

if __name__ == "__main__":
    test_api()
