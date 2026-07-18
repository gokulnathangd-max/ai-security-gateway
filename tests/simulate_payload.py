import json
from engine.gateway import ProductionGatewayEngine

def run_simulation():
    engine = ProductionGatewayEngine()
    
    # Mock payload containing a dynamic string inside an active SQL query
    mock_source = """
def process_user_login(db_cursor, username, password):
    # Dynamic string formatting vulnerability (CWE-89)
    query = "SELECT * FROM users WHERE user = '%s' AND pass = '%s'" % (username, password)
    db_cursor.execute(query)
"""
    
    print("--- Running AI Code Forensics and Security Gateway Scan ---")
    report = engine.analyze_source(mock_source, filename="login_service.py")
    print(json.dumps(report, indent=2))

if __name__ == "__main__":
    run_simulation()
