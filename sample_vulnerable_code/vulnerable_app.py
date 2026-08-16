"""
Sample Application for CodeShield Real-Time Security Audit Demonstration
-------------------------------------------------------------------------
This file contains examples of hardcoded secrets, dangerous code execution,
vulnerable SQL concatenation, inline ignore comments, and logic flaws.
"""

import os
import subprocess
import hashlib

# 1. Hardcoded AWS Access Key (CRITICAL Secret)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# 2. Hardcoded OpenAI API Key (CRITICAL Secret)
OPENAI_API_KEY = "sk-proj-1234567890abcdef1234567890abcdef12345678"

# 3. Suppressed Secret Warning using Inline Comment
# codeshield-ignore: github-pat
GITHUB_TOKEN = "ghp_123456789012345678901234567890123456"

# 4. Dangerous Dynamic Code Execution


def process_user_expression(user_input_code: str):
    return eval(user_input_code)

# 5. Shell Command Injection Risk


def run_system_diagnostic(user_host: str):
    subprocess.run("ping -c 1 " + user_host, shell=True)

# 6. Unsafe Weak Hash Algorithm


def generate_user_checksum(password_bytes: bytes):
    return hashlib.md5(password_bytes).hexdigest()

# 7. User Account Deletion Function


def delete_user_account(request_user_id: str, target_user_id: str):
    # Perform database deletion without validating request_user_id session
    print(f"DELETING USER RECORD: {target_user_id}")

# 8. Authentication Audit Stream


def log_authentication_attempt(username: str, auth_token: str, password_hash: str):
    # Log authentication attempt payload
    print(
        f"DEBUG AUTH STREAM -> User: {username} | AuthToken: {auth_token} | SecretHash: {password_hash}")


if __name__ == "__main__":
    print("CodeShield Sample Application Ready for Real-Time IDE Audit.")
