"""
CodeShield - Automated Unit Tests
---------------------------------
Comprehensive unit test suite for Rule Engine, Ignore Manager, Gitignore Auditor, and Ollama bridge.
"""

import sys
import os
import unittest

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from backend.ignore_manager import IgnoreManager
from backend.rule_engine import CodeSecurityAnalyzer, calculate_shannon_entropy
from backend.gitignore_checker import GitignoreAuditor
from backend.ai_engine import OllamaSecurityAuditor

class TestCodeShield(unittest.TestCase):

    def test_ignore_manager_line_suppression(self):
        code = """
        AWS_KEY = "AKIA1234567890ABCDEX" # codeshield-ignore
        OPENAI_KEY = "sk-1234567890abcdef1234567890" # codeshield-ignore: openai-api-key
        OTHER_SECRET = "sk-9999999999abcdef"
        """
        mgr = IgnoreManager(code)
        self.assertTrue(mgr.is_finding_ignored(2, "aws-access-key"))
        self.assertTrue(mgr.is_finding_ignored(3, "openai-api-key"))
        self.assertFalse(mgr.is_finding_ignored(3, "aws-access-key"))
        self.assertFalse(mgr.is_finding_ignored(4, "openai-api-key"))

    def test_shannon_entropy(self):
        low_entropy = calculate_shannon_entropy("aaaaaaa")
        high_entropy = calculate_shannon_entropy("aX9#b$K2!pZ19mQ")
        self.assertGreater(high_entropy, low_entropy)

    def test_rule_engine_secret_detection(self):
        analyzer = CodeSecurityAnalyzer()
        code = 'AWS_SECRET_KEY = "AKIA1234567890ABCDEX"'
        findings = analyzer.scan_code(code, "test.py")
        self.assertTrue(any(f.rule_id == "aws-access-key" for f in findings))

    def test_vulnerability_detection(self):
        analyzer = CodeSecurityAnalyzer()
        code = 'eval("import os; os.system(\'ls\')")'
        findings = analyzer.scan_code(code, "test.py")
        self.assertTrue(any(f.rule_id == "python-eval" for f in findings))

    def test_gitignore_auditor(self):
        # Create temp dir for testing
        test_dir = os.path.abspath("backend/tests/temp_workspace")
        os.makedirs(test_dir, exist_ok=True)
        env_file = os.path.join(test_dir, ".env")
        with open(env_file, "w") as f:
            f.write("SECRET=123")

        auditor = GitignoreAuditor(test_dir)
        res = auditor.audit_workspace()
        self.assertIn(".env", res["unignored_sensitive_files"])

        # Cleanup
        os.remove(env_file)
        os.rmdir(test_dir)

    def test_ollama_fallback(self):
        auditor = OllamaSecurityAuditor(base_url="http://127.0.0.1:9999") # Non-existent port
        stat = auditor.check_availability()
        self.assertFalse(stat["available"])

if __name__ == "__main__":
    unittest.main()
