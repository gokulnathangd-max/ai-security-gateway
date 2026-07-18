import unittest
from engine.gateway import ProductionGatewayEngine

class TestGatewayEngine(unittest.TestCase):
    def setUp(self):
        # Initializes using default rules config rules/rules_config.json
        self.engine = ProductionGatewayEngine()

    def test_safe_python_script(self):
        source_code = """
def greet(name: str):
    message = f"Hello, {name}!"
    print(message)
    return message

for i in range(5):
    greet(str(i))
"""
        report = self.engine.analyze_source(source_code, "safe.py")
        self.assertEqual(report["status"], "PASSED")
        self.assertEqual(len(report["findings"]), 0)
        self.assertGreater(report["ai_confidence_score"], 0.0)

    def test_rce_eval_vulnerability(self):
        source_code = """
def run_dynamic_command(user_input: str):
    eval(user_input)
"""
        report = self.engine.analyze_source(source_code, "rce_eval.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-94" and f["severity"] == "CRITICAL" for f in findings))

    def test_rce_exec_vulnerability(self):
        source_code = """
def run_dynamic_command(user_input: str):
    exec(user_input)
"""
        report = self.engine.analyze_source(source_code, "rce_exec.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-94" and f["severity"] == "CRITICAL" for f in findings))

    def test_sql_injection_fstring(self):
        source_code = """
def get_user_data(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = '{user_id}'"
    cursor.execute(query)
"""
        report = self.engine.analyze_source(source_code, "sqli_fstring.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-89" and f["severity"] == "HIGH" for f in findings))

    def test_sql_injection_format(self):
        source_code = """
def get_user_data(cursor, user_id):
    query = "SELECT * FROM users WHERE id = '{}'".format(user_id)
    cursor.execute(query)
"""
        report = self.engine.analyze_source(source_code, "sqli_format.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-89" and f["severity"] == "HIGH" for f in findings))

    def test_sql_injection_addition(self):
        source_code = """
def get_user_data(cursor, user_id):
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
"""
        report = self.engine.analyze_source(source_code, "sqli_addition.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-89" and f["severity"] == "HIGH" for f in findings))

    def test_sql_injection_modulo(self):
        source_code = """
def get_user_data(cursor, user_id):
    query = "SELECT * FROM users WHERE id = '%s'" % user_id
    cursor.execute(query)
"""
        report = self.engine.analyze_source(source_code, "sqli_modulo.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-89" and f["severity"] == "HIGH" for f in findings))

    def test_sql_safe_parameterized(self):
        source_code = """
def get_user_data(cursor, user_id):
    query = "SELECT * FROM users WHERE id = %s"
    cursor.execute(query, (user_id,))
"""
        report = self.engine.analyze_source(source_code, "sqli_safe.py")
        self.assertEqual(report["status"], "PASSED")
        self.assertEqual(len(report["findings"]), 0)

    def test_path_traversal_open(self):
        source_code = """
def load_profile(user_path):
    # CWE-22 Path Traversal
    filepath = "/var/data/" + user_path
    with open(filepath, "r") as f:
        return f.read()
"""
        report = self.engine.analyze_source(source_code, "traversal.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-22" and f["severity"] == "MEDIUM" for f in findings))

    def test_command_injection_subprocess(self):
        source_code = """
import subprocess

def ping_host(ip_addr):
    # CWE-78 OS Command Injection
    cmd = "ping -c 1 " + ip_addr
    subprocess.run(cmd, shell=True)
"""
        report = self.engine.analyze_source(source_code, "command_inj.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-78" and f["severity"] == "CRITICAL" for f in findings))

    def test_custom_rule_banned_deserialization(self):
        source_code = """
import pickle

def restore_session(payload):
    # CWE-502 Banned deserialization
    return pickle.loads(payload)
"""
        report = self.engine.analyze_source(source_code, "custom_deserialization.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-502" and f["severity"] == "CRITICAL" for f in findings))

    def test_risky_cryptography_md5(self):
        source_code = """
import hashlib

def hash_pass(password):
    # CWE-327 weak hashing
    return hashlib.md5(password.encode()).hexdigest()
"""
        report = self.engine.analyze_source(source_code, "weak_crypto.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-327" and f["severity"] == "MEDIUM" for f in findings))

    def test_improper_certificate_validation(self):
        source_code = """
import requests

def fetch_data(url):
    # CWE-295 disabled verification
    return requests.get(url, verify=False)
"""
        report = self.engine.analyze_source(source_code, "disabled_ssl.py")
        self.assertEqual(report["status"], "REJECTED")
        findings = report["findings"]
        self.assertTrue(any(f["cwe"] == "CWE-295" and f["severity"] == "HIGH" for f in findings))

if __name__ == "__main__":
    unittest.main()
