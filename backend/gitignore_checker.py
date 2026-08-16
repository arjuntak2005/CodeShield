"""
CodeShield - Gitignore & Sensitive File Auditor
-----------------------------------------------
Scans project directory to ensure secret files (.env, *.pem, credentials.json)
are strictly ignored by Git to prevent public repository data leaks.
"""

import os
from typing import List, Dict, Any

# Common sensitive file patterns that MUST be in .gitignore
SENSITIVE_FILE_PATTERNS = [
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "*.pem",
    "*.key",
    "id_rsa",
    "credentials.json",
    "client_secret.json",
    "secrets.json"
]

class GitignoreAuditor:
    """
    Audits .gitignore health and secret exposure risks across workspace.
    """

    def __init__(self, workspace_root: str):
        self.workspace_root = workspace_root
        self.gitignore_path = os.path.join(workspace_root, ".gitignore")

    def audit_workspace(self) -> Dict[str, Any]:
        """
        Performs audit of workspace .gitignore file and sensitive files present.
        """
        has_gitignore = os.path.exists(self.gitignore_path)
        ignored_patterns = set()

        if has_gitignore:
            try:
                with open(self.gitignore_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            ignored_patterns.add(line)
            except Exception as e:
                pass

        unignored_sensitive_files = []
        missing_gitignore_entries = []

        # Check existing sensitive files in workspace
        for root, dirs, files in os.walk(self.workspace_root):
            # Skip .git, node_modules, .venv directories
            dirs[:] = [d for d in dirs if d not in [".git", "node_modules", ".venv", "__pycache__"]]

            for file in files:
                rel_path = os.path.relpath(os.path.join(root, file), self.workspace_root)
                file_basename = os.path.basename(file)

                # Check if this file is sensitive
                is_sensitive = any(
                    file_basename == pattern or
                    (pattern.startswith("*.") and file_basename.endswith(pattern[1:]))
                    for pattern in SENSITIVE_FILE_PATTERNS
                )

                if is_sensitive:
                    # Check if covered by gitignore
                    is_covered = any(
                        pattern in ignored_patterns or
                        file_basename in ignored_patterns or
                        rel_path in ignored_patterns
                        for pattern in SENSITIVE_FILE_PATTERNS
                    )

                    if not is_covered:
                        unignored_sensitive_files.append(rel_path)

        # Check which default sensitive patterns are missing from .gitignore
        for pattern in SENSITIVE_FILE_PATTERNS:
            if pattern not in ignored_patterns:
                missing_gitignore_entries.append(pattern)

        health_score = 100
        if not has_gitignore:
            health_score -= 50
        if unignored_sensitive_files:
            health_score -= min(40, len(unignored_sensitive_files) * 20)

        return {
            "has_gitignore": has_gitignore,
            "health_score": max(0, health_score),
            "unignored_sensitive_files": unignored_sensitive_files,
            "missing_recommended_entries": missing_gitignore_entries,
            "status": "SECURE" if health_score >= 80 else ("WARNING" if health_score >= 50 else "RISK")
        }

    def append_to_gitignore(self, entries: List[str]) -> bool:
        """
        Safely appends missing sensitive entries to .gitignore.
        """
        try:
            existing = set()
            if os.path.exists(self.gitignore_path):
                with open(self.gitignore_path, "r", encoding="utf-8") as f:
                    existing = {line.strip() for line in f}

            with open(self.gitignore_path, "a", encoding="utf-8") as f:
                f.write("\n# CodeShield Security Protections\n")
                for entry in entries:
                    if entry not in existing:
                        f.write(f"{entry}\n")
            return True
        except Exception as e:
            return False
