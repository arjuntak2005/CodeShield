"""
CodeShield - Rule & Secret Analysis Engine
------------------------------------------
Static code analyzer detecting hardcoded credentials, high-entropy secrets,
dangerous API calls, SQL injection patterns, and unsafe deserialization.
"""

import re
import math
import ast
import sys
import os
from typing import List, Dict, Any

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.ignore_manager import IgnoreManager

class Finding:
    """
    Represents a detected security vulnerability or secret exposure.
    """
    def __init__(self, rule_id: str, title: str, description: str, 
                 severity: str, line_number: int, start_col: int, end_col: int, 
                 remediation: str, finding_type: str = "security"):
        self.rule_id = rule_id
        self.title = title
        self.description = description
        self.severity = severity  # 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
        self.line_number = line_number
        self.start_col = start_col
        self.end_col = end_col
        self.remediation = remediation
        self.finding_type = finding_type # 'secret' or 'vulnerability'

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "line_number": self.line_number,
            "start_col": self.start_col,
            "end_col": self.end_col,
            "remediation": self.remediation,
            "finding_type": self.finding_type
        }

# Regex patterns for Hardcoded Secret Detection
SECRET_PATTERNS = [
    {
        "id": "aws-access-key",
        "title": "AWS Access Key ID Hardcoded",
        "regex": re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
        "severity": "CRITICAL",
        "description": "Hardcoded AWS Access Key ID detected. Anyone with read access to this code can access your AWS resources.",
        "remediation": "Store AWS credentials in environment variables or standard ~/.aws/credentials file."
    },
    {
        "id": "aws-secret-key",
        "title": "AWS Secret Access Key Hardcoded",
        "regex": re.compile(r'(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']'),
        "severity": "CRITICAL",
        "description": "AWS Secret Access Key hardcoded in source file.",
        "remediation": "Remove secret key from source code immediately and revoke it in AWS IAM console."
    },
    {
        "id": "openai-api-key",
        "title": "OpenAI API Key Detected",
        "regex": re.compile(r'\b(sk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_\-]{20,120})\b'),
        "severity": "CRITICAL",
        "description": "Live OpenAI API Key hardcoded. Unauthorized users can make costly API requests.",
        "remediation": "Use `os.environ.get('OPENAI_API_KEY')` instead of hardcoding."
    },
    {
        "id": "github-pat",
        "title": "GitHub Personal Access Token",
        "regex": re.compile(r'\b(ghp_[a-zA-Z0-9]{36})\b'),
        "severity": "CRITICAL",
        "description": "GitHub Personal Access Token exposed.",
        "remediation": "Revoke token on GitHub and inject via environment variables."
    },
    {
        "id": "jwt-token",
        "title": "Hardcoded JWT Token",
        "regex": re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b'),
        "severity": "HIGH",
        "description": "Hardcoded JSON Web Token (JWT) string detected.",
        "remediation": "Generate JWT tokens dynamically at runtime rather than embedding static tokens."
    },
    {
        "id": "private-key",
        "title": "Embedded RSA/SSH Private Key",
        "regex": re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----'),
        "severity": "CRITICAL",
        "description": "Private cryptographic key exposed in code repository.",
        "remediation": "Move private keys to secure secret store or encrypted file vault."
    },
    {
        "id": "database-url-password",
        "title": "Database Connection String with Password",
        "regex": re.compile(r'(?i)\b(postgres|postgresql|mysql|mongodb|redis)://[a-zA-Z0-9_\-]+:([^@\s]+)@[a-zA-Z0-9_\-.]+'),
        "severity": "HIGH",
        "description": "Database connection URI contains hardcoded authentication password.",
        "remediation": "Construct database URI dynamically using environment variables."
    },
    {
        "id": "generic-password",
        "title": "Hardcoded Password / Secret Assignment",
        "regex": re.compile(r'(?i)\b(password|passwd|secret_key|api_secret|api_key|db_pass|auth_token)\s*[:=]\s*["\']([^"\'\s]{6,})["\']'),
        "severity": "HIGH",
        "description": "Variable assignment containing plain-text password or secret.",
        "remediation": "Retrieve credentials from environment configuration."
    }
]

# Patterns for Dangerous Code Vulnerabilities
VULNERABILITY_PATTERNS = [
    {
        "id": "python-eval",
        "title": "Unsafe Dynamic Code Execution (eval)",
        "regex": re.compile(r'\beval\s*\('),
        "severity": "HIGH",
        "description": "Use of `eval()` allows execution of arbitrary code if passed user-controlled input.",
        "remediation": "Avoid `eval()`. Use `ast.literal_eval()` for safely parsing literals."
    },
    {
        "id": "python-exec",
        "title": "Unsafe Dynamic Code Execution (exec)",
        "regex": re.compile(r'\bexec\s*\('),
        "severity": "HIGH",
        "description": "`exec()` evaluates arbitrary Python code statements, creating Remote Code Execution risks.",
        "remediation": "Refactor logic to eliminate `exec()` calls."
    },
    {
        "id": "subprocess-shell-true",
        "title": "Command Injection Vulnerability (shell=True)",
        "regex": re.compile(r'subprocess\.(?:Popen|run|call|check_output)\s*\(.*shell\s*=\s*True'),
        "severity": "HIGH",
        "description": "Invoking shell subprocesses with `shell=True` exposes the system to Command Injection.",
        "remediation": "Set `shell=False` and pass arguments as a list of strings."
    },
    {
        "id": "sql-injection-concat",
        "title": "Potential SQL Injection",
        "regex": re.compile(r'(?i)(SELECT|INSERT|UPDATE|DELETE)\s+.*(?:%s|\+|f["\'].*\{.*\}|format\s*\()'),
        "severity": "CRITICAL",
        "description": "Raw string concatenation or formatting inside SQL query string.",
        "remediation": "Use parameterized queries / prepared statements (e.g. `cursor.execute(sql, (param,))`)."
    },
    {
        "id": "pickle-deserialization",
        "title": "Unsafe Object Deserialization (pickle)",
        "regex": re.compile(r'\bpickle\.loads?\s*\('),
        "severity": "HIGH",
        "description": "Deserializing untrusted data with `pickle` can execute arbitrary code.",
        "remediation": "Use safer serialization formats like JSON (`json.loads`) or `msgpack`."
    },
    {
        "id": "weak-hash-md5",
        "title": "Weak Hashing Algorithm (MD5/SHA1)",
        "regex": re.compile(r'\bhashlib\.(?:md5|sha1)\s*\('),
        "severity": "MEDIUM",
        "description": "MD5 and SHA1 are cryptographically broken and susceptible to collision attacks.",
        "remediation": "Use SHA-256 (`hashlib.sha256()`) or bcrypt/argon2 for password hashing."
    },
    {
        "id": "flask-debug-true",
        "title": "Flask App Running with Debug Enabled",
        "regex": re.compile(r'\bapp\.run\s*\(.*debug\s*=\s*True'),
        "severity": "MEDIUM",
        "description": "Running web applications with `debug=True` exposes interactive debugger consoles in production.",
        "remediation": "Ensure debug mode is disabled (`debug=False`) when deploying."
    }
]

def calculate_shannon_entropy(data: str) -> float:
    """
    Computes the Shannon entropy of a string to detect high-randomness secret keys.
    """
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    char_counts = {}
    for char in data:
        char_counts[char] = char_counts.get(char, 0) + 1
    for count in char_counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

class CodeSecurityAnalyzer:
    """
    Analyzes code snippets using rule matching, AST verification, and Shannon entropy.
    """

    def __init__(self):
        pass

    def scan_code(self, code_text: str, filename: str = "unknown") -> List[Finding]:
        """
        Executes complete security audit on code string.
        """
        findings: List[Finding] = []
        ignore_mgr = IgnoreManager(code_text)

        lines = code_text.splitlines()

        # 1. Scan for Secrets (Regex + Shannon Entropy)
        for line_num, line in enumerate(lines, start=1):
            # Check secret regexes
            for pattern in SECRET_PATTERNS:
                if ignore_mgr.is_finding_ignored(line_num, pattern["id"]):
                    continue

                for match in pattern["regex"].finditer(line):
                    matched_str = match.group(0)
                    start_col = match.start()
                    end_col = match.end()

                    finding = Finding(
                        rule_id=pattern["id"],
                        title=pattern["title"],
                        description=pattern["description"],
                        severity=pattern["severity"],
                        line_number=line_num,
                        start_col=start_col,
                        end_col=end_col,
                        remediation=pattern["remediation"],
                        finding_type="secret"
                    )
                    findings.append(finding)

            # High Entropy string check (for generic unpatterned secret assignments)
            self._check_high_entropy_line(line, line_num, ignore_mgr, findings)

            # 2. Check Code Vulnerabilities (Regex)
            for pattern in VULNERABILITY_PATTERNS:
                if ignore_mgr.is_finding_ignored(line_num, pattern["id"]):
                    continue

                for match in pattern["regex"].finditer(line):
                    finding = Finding(
                        rule_id=pattern["id"],
                        title=pattern["title"],
                        description=pattern["description"],
                        severity=pattern["severity"],
                        line_number=line_num,
                        start_col=match.start(),
                        end_col=match.end(),
                        remediation=pattern["remediation"],
                        finding_type="vulnerability"
                    )
                    findings.append(finding)

        # 3. Python AST Security Audit (if Python file)
        if filename.endswith(".py") or "def " in code_text or "import " in code_text:
            self._scan_python_ast(code_text, ignore_mgr, findings)

        return findings

    def _check_high_entropy_line(self, line: str, line_num: int, ignore_mgr: IgnoreManager, findings: List[Finding]):
        """
        Flags assigned string literals with exceptionally high Shannon entropy (> 4.5).
        """
        if ignore_mgr.is_finding_ignored(line_num, "high-entropy-secret"):
            return

        # Look for string assignments like var_name = "x7a9Fk2..."
        string_assign_match = re.search(r'=\s*["\']([A-Za-z0-9+/=_\-]{20,})["\']', line)
        if string_assign_match:
            candidate = string_assign_match.group(1)
            entropy = calculate_shannon_entropy(candidate)
            # High entropy threshold for secret tokens
            if entropy >= 4.5:
                # Make sure it isn't already matched by standard secret regex
                start_col = string_assign_match.start(1)
                end_col = string_assign_match.end(1)
                
                # Check for overlap with existing findings
                already_reported = any(f.line_number == line_num and f.start_col == start_col for f in findings)
                if not already_reported:
                    findings.append(Finding(
                        rule_id="high-entropy-secret",
                        title=f"High Entropy Secret Candidate (Entropy: {entropy:.2f})",
                        description="This string contains high randomness typical of cryptographic keys, API tokens, or secrets.",
                        severity="MEDIUM",
                        line_number=line_num,
                        start_col=start_col,
                        end_col=end_col,
                        remediation="If this is a secret, store it in an environment variable.",
                        finding_type="secret"
                    ))

    def _scan_python_ast(self, code_text: str, ignore_mgr: IgnoreManager, findings: List[Finding]):
        """
        Uses Python AST parser to detect structural code flaws safely.
        """
        try:
            tree = ast.parse(code_text)
        except SyntaxError:
            # Code is mid-type or incomplete, skip AST audit
            return

        for node in ast.walk(tree):
            # Check for hardcoded credentials in function call kwargs (e.g. boto3.client('s3', aws_access_key_id='...'))
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    if keyword.arg in ['aws_access_key_id', 'aws_secret_access_key', 'api_key', 'secret_key', 'password']:
                        if isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, str):
                            line_num = keyword.value.lineno
                            if not ignore_mgr.is_finding_ignored(line_num, "ast-hardcoded-kwarg"):
                                findings.append(Finding(
                                    rule_id="ast-hardcoded-kwarg",
                                    title=f"Hardcoded Keyword Argument '{keyword.arg}'",
                                    description=f"Direct string constant passed to security argument '{keyword.arg}'.",
                                    severity="HIGH",
                                    line_number=line_num,
                                    start_col=keyword.value.col_offset,
                                    end_col=keyword.value.end_col_offset or (keyword.value.col_offset + 10),
                                    remediation=f"Pass `{keyword.arg}=os.environ.get('{keyword.arg.upper()}')` instead.",
                                    finding_type="secret"
                                ))
