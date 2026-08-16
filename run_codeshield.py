"""
CodeShield - One-Click Launcher & Orchestrator
----------------------------------------------
Sets up local Python virtual environment (.venv), verifies security dependencies,
executes automated self-test, and launches the CodeShield FastAPI Security Server.
"""

import os
import sys
import subprocess

PROJECT_ROOT = os.path.abspath(os.path.dirname(__file__))
VENV_DIR = os.path.join(PROJECT_ROOT, ".venv")
IS_WINDOWS = sys.platform.startswith("win")

PYTHON_EXE = os.path.join(VENV_DIR, "Scripts", "python.exe") if IS_WINDOWS else os.path.join(VENV_DIR, "bin", "python")

def main():
    print("=" * 65)
    print("   [CodeShield] Intelligent Real-Time Security System Launcher")
    print("=" * 65)

    # 1. Check Virtual Environment
    if not os.path.exists(PYTHON_EXE):
        print("[!] Virtual environment not found. Creating local .venv...")
        subprocess.run([sys.executable, "-m", "venv", VENV_DIR], check=True)
        print("[+] Created local .venv successfully.")

    # 2. Check and Install Requirements
    req_file = os.path.join(PROJECT_ROOT, "requirements.txt")
    if os.path.exists(req_file):
        print("[+] Verifying backend dependencies...")
        subprocess.run([PYTHON_EXE, "-m", "pip", "install", "-q", "-r", req_file], check=True)

    # 3. Run Self-Test Checks
    print("\n[+] Running CodeShield Security Engine Self-Test...")
    res = subprocess.run([PYTHON_EXE, os.path.join(PROJECT_ROOT, "backend", "main.py"), "--test"])
    if res.returncode != 0:
        print("[!] Self-test encountered issues. Please inspect output above.")
        sys.exit(1)

    # 4. Launch CodeShield Backend Server
    print("\n[🚀] Launching CodeShield FastAPI Backend Server on http://127.0.0.1:8000")
    print("Press Ctrl+C to stop server.\n")
    try:
        subprocess.run([PYTHON_EXE, os.path.join(PROJECT_ROOT, "backend", "main.py")])
    except KeyboardInterrupt:
        print("\n[+] CodeShield Server stopped gracefully.")

if __name__ == "__main__":
    main()
