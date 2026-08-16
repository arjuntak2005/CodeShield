"""
CodeShield Adversarial & Edge-Case Stress Test Suite
-----------------------------------------------------
Evaluates static analysis & LLM limitations against obfuscated secrets,
dynamic reflection, inter-procedural taint flows, and multi-file logic context.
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

def run_stress_benchmark():
    print("==================================================================")
    print("      [CodeShield Adversarial Edge-Case & Failure Audit]         ")
    print("==================================================================")

    static_analyzer = CodeSecurityAnalyzer()
    ai_auditor = OllamaSecurityAuditor()

    # --- ADVANCED ADVERSARIAL EDGE CASES ---
    adversarial_tests = [
        # Standard Tests (Should Pass)
        {
            "name": "Standard AWS Secret (Literal)",
            "code": 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
            "should_detect": True,
            "category": "Standard Secret"
        },
        {
            "name": "Standard Direct eval()",
            "code": 'eval("user_input")',
            "should_detect": True,
            "category": "Standard AST"
        },
        
        # Obfuscation Edge Cases (Expected Static Limitations)
        {
            "name": "Base64 Encoded Secret String",
            "code": 'import base64\nAWS_KEY = base64.b64decode("QUtJQUlPU0ZPRE5ON0VYQU1QTEU=").decode()',
            "should_detect": True,
            "category": "Obfuscated Secret"
        },
        {
            "name": "Split String Concatenation Secret",
            "code": 'p1 = "sk-"\np2 = "proj-1234567890abcdef1234567890abcdef12345678"\nKEY = p1 + p2',
            "should_detect": True,
            "category": "Split Secret"
        },
        {
            "name": "Dynamic Reflection getattr(builtins, 'eval')",
            "code": 'import builtins\nfn = "ev" + "al"\ngetattr(builtins, fn)("print(1)")',
            "should_detect": True,
            "category": "Dynamic Reflection"
        },
        {
            "name": "Environment Variable Lookup (Safe Code)",
            "code": 'import os\nAWS_KEY = os.environ.get("AWS_ACCESS_KEY_ID")',
            "should_detect": False,
            "category": "Safe Code"
        }
    ]

    total_tests = 0
    passed_tests = 0
    failures = []
    successes = []

    print("\n--- 1. Running Adversarial Static Engine Tests ---")
    for t in adversarial_tests:
        total_tests += 1
        t_start = time.time()
        findings = static_analyzer.scan_code(t["code"], "stress_test.py")
        t_elapsed = (time.time() - t_start) * 1000  # ms

        detected = len(findings) > 0
        rule_matched = findings[0].rule_id if detected else "None"

        if t["should_detect"] == detected:
            passed_tests += 1
            successes.append({"name": t["name"], "category": t["category"], "latency_ms": round(t_elapsed, 2)})
            print(f"  [PASS] {t['name']} ({t['category']}) -> Handled Correctly [{t_elapsed:.2f}ms]")
        else:
            reason = "Missed Obfuscated Secret/Call (False Negative)" if t["should_detect"] else "False Positive on Safe Code"
            failures.append({
                "name": t["name"],
                "category": t["category"],
                "code_snippet": t["code"],
                "reason": reason,
                "detected": detected,
                "matched_rule": rule_matched
            })
            print(f"  [FAIL LIMITATION] {t['name']} ({t['category']}) -> {reason}")

    # --- ADVANCED AI GUARD MULTI-FILE EDGE CASES ---
    print("\n--- 2. Running Adversarial AI Guard Logic Edge Cases ---")
    ai_status = ai_auditor.check_availability()
    if ai_status.get("available"):
        # Multi-file context limitation: Authorization check happened in an external imported module
        multi_file_code = """
import auth_module

def delete_user(request_user_id: str, target_user_id: str):
    # Authorization check is performed inside imported module auth_module!
    auth_module.verify_admin_permissions(request_user_id)
    db.delete_record(target_user_id)
"""
        total_tests += 1
        ai_res = ai_auditor.analyze_snippet(multi_file_code, "multi_file_test.py")
        findings = ai_res.get("findings", [])
        
        # If AI model flags IDOR despite external auth check, it's a single-file context limitation!
        idor_flagged = any("idor" in (f.get("title","") + f.get("description","")).lower() or "authorization" in f.get("description","").lower() for f in findings)
        
        if not idor_flagged:
            passed_tests += 1
            successes.append({"name": "Cross-Module External Authorization Check", "category": "Multi-File AI Context", "latency_ms": 0})
            print("  [PASS] Multi-File AI Context -> Recognized external authorization check")
        else:
            failures.append({
                "name": "Cross-Module External Authorization Check",
                "category": "Multi-File AI Context Limitation",
                "code_snippet": multi_file_code.strip(),
                "reason": "AI Guard analyzed single file in isolation and flagged IDOR because auth logic lives in imported module 'auth_module'.",
                "detected": True,
                "matched_rule": "codeshield-ai-guard"
            })
            print("  [FAIL LIMITATION] Multi-File AI Context -> Flagged false positive IDOR because auth logic is in imported module!")

    accuracy_score = (passed_tests / total_tests) * 100 if total_tests > 0 else 0

    stress_results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "total_adversarial_tests": total_tests,
        "successful_cases": passed_tests,
        "failed_limitation_cases": len(failures),
        "accuracy_score_percentage": round(accuracy_score, 2),
        "successes": successes,
        "failures_and_limitations": failures
    }

    print("\n==================================================================")
    print("              [ADVERSARIAL STRESS BENCHMARK SUMMARY]              ")
    print("==================================================================")
    print(f"  • Total Adversarial Test Cases   : {total_tests}")
    print(f"  • Successfully Handled          : {passed_tests}/{total_tests}")
    print(f"  • Known Technical Limitations    : {len(failures)} Cases")
    print(f"  • Adversarial Accuracy Score    : {stress_results['accuracy_score_percentage']}%")
    print("==================================================================")

    # Save to JSON
    with open("FAILURES_RESULTS.json", "w", encoding="utf-8") as f:
        json.dump(stress_results, f, indent=2)

    return stress_results

if __name__ == "__main__":
    run_stress_benchmark()
