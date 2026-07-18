import unittest
from engine.gateway import ProductionGatewayEngine
from engine.remediator import CodeRemediator

class TestCodeRemediator(unittest.TestCase):
    def setUp(self):
        self.engine = ProductionGatewayEngine()
        self.remediator = CodeRemediator()

    def test_remediate_ssl(self):
        source = "import requests\nresp = requests.get('https://example.com', verify=False)"
        # Scan first
        report = self.engine.analyze_source(source, "ssl.py")
        self.assertEqual(report["status"], "REJECTED")
        
        # Remediate
        fixed = self.remediator.remediate(source, report["findings"])
        self.assertIn("verify=True", fixed)
        
        # Re-scan to verify it passes
        fixed_report = self.engine.analyze_source(fixed, "ssl.py")
        self.assertEqual(fixed_report["status"], "PASSED")

    def test_remediate_crypto(self):
        source = "import hashlib\nh = hashlib.md5(b'password').hexdigest()"
        report = self.engine.analyze_source(source, "crypto.py")
        self.assertEqual(report["status"], "REJECTED")
        
        fixed = self.remediator.remediate(source, report["findings"])
        self.assertIn("hashlib.sha256", fixed)
        
        fixed_report = self.engine.analyze_source(fixed, "crypto.py")
        self.assertEqual(fixed_report["status"], "PASSED")

    def test_remediate_sqli_percent(self):
        source = "def run(cursor, val):\n    cursor.execute(\"SELECT * FROM x WHERE y = '%s'\" % val)"
        report = self.engine.analyze_source(source, "sqli.py")
        self.assertEqual(report["status"], "REJECTED")
        
        fixed = self.remediator.remediate(source, report["findings"])
        self.assertIn("execute(\"SELECT * FROM x WHERE y = '%s'\", val)", fixed)
        
        fixed_report = self.engine.analyze_source(fixed, "sqli.py")
        self.assertEqual(fixed_report["status"], "PASSED")

if __name__ == "__main__":
    unittest.main()
