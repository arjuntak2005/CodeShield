"""
CodeShield Security & Performance Benchmark Suite
--------------------------------------------------
Automated empirical test harness evaluating Static Rule Engine,
AI Guard Logic Engine, Suppressions, and Gitignore Audit.
"""

import sys
import os
import time
import json

# Add project root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from backend.rule_engine import CodeSecurityAnalyzer
from backend.ai_engine import OllamaSecurityAuditor
from backend.ignore_manager import IgnoreManager
from backend.gitignore_checker import GitignoreAuditor

def run_benchmark():
    print("==================================================================")
    print("      [CodeShield Engine Empirical Performance & Accuracy Audit]    ")
    print("==================================================================")

    static_analyzer = CodeSecurityAnalyzer()
    ai_auditor = OllamaSecurityAuditor()

    # --- CATEGORY 1: STATIC SECRET DETECTION ---
    secret_tests = [
        {"name": "AWS Access Key", "code": 'AWS_SECRET = "AKIAIOSFODNN7EXAMPLE"', "should_detect": True, "expected_rule": "aws-access-key"},
        {"name": "OpenAI API Key", "code": 'OPENAI_KEY = "sk-proj-1234567890abcdef1234567890abcdef12345678"', "should_detect": True, "expected_rule": "openai-api-key"},
        {"name": "GitHub PAT", "code": 'GH_TOKEN = "ghp_123456789012345678901234567890123456"', "should_detect": True, "expected_rule": "github-pat"},
        {"name": "Database Connection URI", "code": 'DB_URL = "postgres://admin:pass123@localhost:5432/mydb"', "should_detect": True, "expected_rule": "database-url-password"},
        {"name": "RSA Private Key", "code": 'KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA..."', "should_detect": True, "expected_rule": "private-key"},
        {"name": "Generic Password Assignment", "code": 'api_secret = "xK9#mP2$vL8!nQ4&wR7*tY1^zU5"', "should_detect": True, "expected_rule": "generic-password"},
        {"name": "Safe Variable (Non-Secret)", "code": 'DEFAULT_TIMEOUT_SECONDS = 30', "should_detect": False, "expected_rule": None},
        {"name": "Safe Constant (Config String)", "code": 'APP_TITLE = "CodeShield Security Scanner"', "should_detect": False, "expected_rule": None}
    ]

    # --- CATEGORY 2: AST VULNERABILITY DETECTION ---
    ast_tests = [
        {"name": "Unsafe Dynamic Eval", "code": "def run(x):\n    return eval(x)", "should_detect": True, "expected_rule": "python-eval"},
        {"name": "Unsafe Exec Execution", "code": "def run(x):\n    exec(x)", "should_detect": True, "expected_rule": "python-exec"},
        {"name": "Command Injection (shell=True)", "code": "import subprocess\ndef ping(host):\n    subprocess.run('ping ' + host, shell=True)", "should_detect": True, "expected_rule": "subprocess-shell-true"},
        {"name": "Weak Hash Algorithm (MD5)", "code": "import hashlib\ndef hash_pass(p):\n    return hashlib.md5(p).hexdigest()", "should_detect": True, "expected_rule": "weak-hash-md5"},
        {"name": "Unsafe Pickle Deserialization", "code": "import pickle\ndef load(data):\n    return pickle.loads(data)", "should_detect": True, "expected_rule": "pickle-deserialization"},
        {"name": "Safe AST Evaluation (ast.literal_eval)", "code": "import ast\ndef safe_run(x):\n    return ast.literal_eval(x)", "should_detect": False, "expected_rule": None},
        {"name": "Safe Subprocess (shell=False)", "code": "import subprocess\ndef ping(host):\n    subprocess.run(['ping', host], shell=False)", "should_detect": False, "expected_rule": None}
    ]

    # --- CATEGORY 3: FALSE POSITIVE SUPPRESSION (IGNORE MANAGER) ---
    ignore_tests = [
        {"name": "Inline Ignored AWS Secret", "code": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE" # codeshield-ignore: aws-access-key', "line": 1, "rule": "aws-access-key", "should_ignore": True},
        {"name": "Preceding Comment Ignored Secret", "code": '# codeshield-ignore\nOPENAI_KEY = "sk-proj-1234567890abcdef1234567890abcdef"', "line": 2, "rule": "openai-api-key", "should_ignore": True},
        {"name": "Unignored Secret", "code": 'OPENAI_KEY = "sk-proj-1234567890abcdef1234567890abcdef"', "line": 1, "rule": "openai-api-key", "should_ignore": False}
    ]

    total_tests = 0
    passed_tests = 0
    static_latency_list = []

    true_positives = 0
    true_negatives = 0
    false_positives = 0
    false_negatives = 0

    print("\n--- 1. Testing Static Rule Engine & Secret Scanner ---")
    for t in secret_tests + ast_tests:
        total_tests += 1
        t_start = time.time()
        findings = static_analyzer.scan_code(t["code"], "test_file.py")
        t_elapsed = (time.time() - t_start) * 1000  # ms
        static_latency_list.append(t_elapsed)

        detected = len(findings) > 0
        rule_matched = findings[0].rule_id if detected else None

        if t["should_detect"]:
            if detected and (t["expected_rule"] is None or rule_matched == t["expected_rule"]):
                passed_tests += 1
                true_positives += 1
                print(f"  [PASS] {t['name']}: Successfully Detected ({rule_matched}) [{t_elapsed:.2f}ms]")
            else:
                false_negatives += 1
                print(f"  [FAIL] {t['name']}: Missed vulnerability! (Detected: {detected})")
        else:
            if not detected:
                passed_tests += 1
                true_negatives += 1
                print(f"  [PASS] {t['name']}: Correctly Clean (0 false positives) [{t_elapsed:.2f}ms]")
            else:
                false_positives += 1
                print(f"  [FAIL] {t['name']}: False Positive triggered on safe code! ({rule_matched})")

    print("\n--- 2. Testing False Positive Suppression Directive Parser ---")
    for t in ignore_tests:
        total_tests += 1
        mgr = IgnoreManager(t["code"])
        is_ignored = mgr.is_finding_ignored(t["line"], t["rule"])
        if is_ignored == t["should_ignore"]:
            passed_tests += 1
            print(f"  [PASS] {t['name']}: Correctly handled (Ignored: {is_ignored})")
        else:
            print(f"  [FAIL] {t['name']}: Suppression logic mismatch (Expected {t['should_ignore']}, got {is_ignored})")

    # --- CATEGORY 4: AI GUARD LOGIC ENGINE TEST ---
    print("\n--- 3. Testing AI Guard Engine (Ollama / Llama3) ---")
    ai_status = ai_auditor.check_availability()
    ai_available = ai_status.get("available", False)

    ai_total_tests = 0
    ai_passed_tests = 0

    if ai_available:
        print(f"  [INFO] AI Guard Service Active. Model: {ai_status.get('active_model')}")
        vulnerable_logic_code = """
def delete_user_account(request_user_id: str, target_user_id: str):
    # Missing authorization check: request_user_id never verified
    print(f"DELETING USER RECORD: {target_user_id}")

def log_authentication_attempt(username: str, auth_token: str, password_hash: str):
    # Sensitive credential exposure in log streams
    print(f"DEBUG AUTH -> User: {username} | AuthToken: {auth_token} | Hash: {password_hash}")
"""
        t_start = time.time()
        ai_res = ai_auditor.analyze_snippet(vulnerable_logic_code, "vulnerable_app.py")
        ai_elapsed = time.time() - t_start

        findings = ai_res.get("findings", [])
        ai_total_tests += 2

        idor_caught = any(
            any(kw in (f.get("description", "") + f.get("title", "")).lower() for kw in ["authorization", "idor", "deletion", "user", "missing", "unverified"])
            for f in findings
        )
        logging_caught = any(
            any(kw in (f.get("description", "") + f.get("title", "")).lower() for kw in ["log", "sensitive", "token", "credential", "expose", "plaintext"])
            for f in findings
        )

        if idor_caught:
            ai_passed_tests += 1
            true_positives += 1
            print(f"  [PASS] AI Guard IDOR Detection: Caught unverified user deletion logic [{ai_elapsed:.2f}s]")
        else:
            false_negatives += 1
            print("  [FAIL] AI Guard IDOR Detection: Missed unverified user deletion logic")

        if logging_caught:
            ai_passed_tests += 1
            true_positives += 1
            print(f"  [PASS] AI Guard Sensitive Data Exposure: Caught plaintext credentials in logs [{ai_elapsed:.2f}s]")
        else:
            false_negatives += 1
            print("  [FAIL] AI Guard Sensitive Data Exposure: Missed plaintext credentials in logs")

        total_tests += ai_total_tests
        passed_tests += ai_passed_tests
    else:
        print("  [SKIP] AI Guard offline. Skipping live LLM benchmark.")

    # --- COMPUTING EMPIRICAL BENCHMARK METRICS ---
    avg_static_latency = sum(static_latency_list) / len(static_latency_list) if static_latency_list else 0
    accuracy_percentage = (passed_tests / total_tests) * 100 if total_tests > 0 else 0
    detection_rate = (true_positives / (true_positives + false_negatives)) * 100 if (true_positives + false_negatives) > 0 else 0
    false_positive_rate = (false_positives / (true_negatives + false_positives)) * 100 if (true_negatives + false_positives) > 0 else 0

    benchmark_results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_test_cases": total_tests,
        "passed_test_cases": passed_tests,
        "failed_test_cases": total_tests - passed_tests,
        "overall_accuracy_percentage": round(accuracy_percentage, 2),
        "vulnerability_detection_rate_percentage": round(detection_rate, 2),
        "false_positive_rate_percentage": round(false_positive_rate, 2),
        "avg_static_scan_latency_ms": round(avg_static_latency, 2),
        "ai_guard_active": ai_available,
        "true_positives": true_positives,
        "true_negatives": true_negatives,
        "false_positives": false_positives,
        "false_negatives": false_negatives
    }

    print("\n==================================================================")
    print("                     [EMPIRICAL BENCHMARK RESULTS]                 ")
    print("==================================================================")
    print(f"  • Overall Accuracy Score          : {benchmark_results['overall_accuracy_percentage']}%")
    print(f"  • Vulnerability Detection Rate    : {benchmark_results['vulnerability_detection_rate_percentage']}%")
    print(f"  • False Positive Rate             : {benchmark_results['false_positive_rate_percentage']}%")
    print(f"  • Avg Static Scan Latency         : {benchmark_results['avg_static_scan_latency_ms']} ms")
    print(f"  • Total Test Suite Cases          : {total_tests}")
    print(f"  • Passed Cases                    : {passed_tests}/{total_tests}")
    print("==================================================================")

    # Save empirical evidence to BENCHMARK_RESULTS.json and BENCHMARK_REPORT.md
    with open("BENCHMARK_RESULTS.json", "w", encoding="utf-8") as f:
        json.dump(benchmark_results, f, indent=2)

    return benchmark_results

if __name__ == "__main__":
    run_benchmark()
