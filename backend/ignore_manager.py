"""
CodeShield - Inline & Directive Ignore Manager
----------------------------------------------
Allows developers to suppress security warnings gracefully using inline comments.
Supports Python (#), JavaScript/TypeScript (//), HTML/XML (<!-- -->), and CSS (/* */).

Examples of supported directives:
- # codeshield-ignore
- // codeshield-ignore: aws-secret-key
- # codeshield-ignore-file
"""

import re
from typing import List, Set

# Regex pattern matching any variation of codeshield-ignore
IGNORE_PATTERN = re.compile(
    r'(?:#|//|/\*|<!--)\s*codeshield-ignore(?:[:\s]+([\w\-\,]+))?',
    re.IGNORECASE
)
IGNORE_FILE_PATTERN = re.compile(
    r'(?:#|//|/\*|<!--)\s*codeshield-ignore-file',
    re.IGNORECASE
)

class IgnoreManager:
    """
    Manages line-by-line and file-level security warning suppressions.
    """

    def __init__(self, code_text: str):
        self.code_text = code_text
        self.lines = code_text.splitlines()
        self.ignored_lines = set()          # Set of line numbers (1-indexed) ignored completely
        self.rule_ignored_lines = {}         # Line number -> Set of specific rule IDs ignored
        self.is_file_ignored = False
        
        self._parse_directives()

    def _parse_directives(self):
        """
        Scans all lines in the document for ignore directives.
        """
        for index, line in enumerate(self.lines, start=1):
            # Check file-level ignore
            if IGNORE_FILE_PATTERN.search(line):
                self.is_file_ignored = True
                return

            # Check line-level ignore
            match = IGNORE_PATTERN.search(line)
            if match:
                specific_rules = match.group(1)
                if specific_rules:
                    # Ignore specific rules mentioned in directive (comma-separated)
                    rule_set = {r.strip().lower() for r in specific_rules.split(',')}
                    self.rule_ignored_lines[index] = rule_set
                else:
                    # Ignore all security rules for this line
                    self.ignored_lines.add(index)

    def is_finding_ignored(self, line_number: int, rule_id: str) -> bool:
        """
        Returns True if a specific finding on a line is ignored by developer comment.
        Checks current line (N) and preceding line (N-1) if N-1 is a standalone comment line.
        """
        if self.is_file_ignored:
            return True

        # 1. Check exact line (N)
        if self._check_line_ignored(line_number, rule_id):
            return True

        # 2. Check preceding line (N-1) ONLY if line N-1 is a standalone comment line
        prev_line_idx = line_number - 1
        if 1 <= prev_line_idx <= len(self.lines):
            prev_text = self.lines[prev_line_idx - 1].strip()
            if prev_text.startswith(('#', '//', '/*', '<!--')):
                if self._check_line_ignored(prev_line_idx, rule_id):
                    return True

        return False

    def _check_line_ignored(self, line_idx: int, rule_id: str) -> bool:
        if line_idx in self.ignored_lines:
            return True
        if line_idx in self.rule_ignored_lines:
            ignored_rules = self.rule_ignored_lines[line_idx]
            if rule_id.lower() in ignored_rules or 'all' in ignored_rules:
                return True
        return False
