"""
CodeShield - Offline Ollama AI Security Engine
---------------------------------------------
Connects to local offline Ollama instance (http://localhost:11434) to perform
deep semantic vulnerability audits on source code snippets.

Includes smart large-file chunking (for 1000+ line files) and graceful fallback.
"""

import json
import requests
import hashlib
import sys
import os
from typing import Dict, Any, List, Optional

# Ensure project root is in sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.config import config

MAX_CHUNK_LINES = 350  # Optimal line count per LLM context chunk

class OllamaSecurityAuditor:
    """
    Offline LLM integration for semantic vulnerability analysis using Ollama.
    Supports smart large-file chunking to process 1,000+ line files efficiently.
    """

    def __init__(self, base_url: str = config.OLLAMA_BASE_URL, default_model: str = config.DEFAULT_OLLAMA_MODEL):
        self.base_url = base_url
        self.default_model = default_model
        self.cache: Dict[str, Dict[str, Any]] = {}

    def check_availability(self) -> Dict[str, Any]:
        """
        Checks if local Ollama server is running and lists installed models.
        """
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=1.5)
            if resp.status_code == 200:
                data = resp.json()
                models = [m.get("name") for m in data.get("models", [])]
                selected_model = self.default_model
                
                # If default_model is not installed but other models exist, pick first available
                if models and not any(self.default_model in m for m in models):
                    selected_model = models[0]

                return {
                    "available": True,
                    "models": models,
                    "active_model": selected_model,
                    "message": "AI Guard model ready."
                }
        except requests.exceptions.RequestException:
            pass

        return {
            "available": False,
            "models": [],
            "active_model": None,
            "message": "AI Guard service offline or not running. Operating in Rule Engine mode."
        }

    def _split_into_chunks(self, code_snippet: str) -> List[Dict[str, Any]]:
        """
        Smart Chunking: Splits large files (1,000+ lines) into manageable function/class chunks.
        """
        lines = code_snippet.splitlines()
        if len(lines) <= MAX_CHUNK_LINES:
            return [{"start_line": 1, "code": code_snippet}]

        chunks = []
        current_chunk_lines = []
        start_line = 1

        for idx, line in enumerate(lines, start=1):
            current_chunk_lines.append(line)
            # Break chunk at function/class definition or when limit is reached
            if len(current_chunk_lines) >= MAX_CHUNK_LINES or (len(current_chunk_lines) > 200 and line.startswith(("def ", "class ", "function ", "export "))):
                chunks.append({
                    "start_line": start_line,
                    "code": "\n".join(current_chunk_lines)
                })
                start_line = idx + 1
                current_chunk_lines = []

        if current_chunk_lines:
            chunks.append({
                "start_line": start_line,
                "code": "\n".join(current_chunk_lines)
            })

        return chunks

    def analyze_snippet(self, code_snippet: str, filename: str = "file.py") -> Dict[str, Any]:
        """
        Performs semantic security analysis of code using local Ollama model.
        Automatically chunks large files to fit within LLM context window.
        """
        status = self.check_availability()
        if not status["available"]:
            return {
                "ai_enabled": False,
                "findings": [],
                "reason": status["message"]
            }

        # Check Cache to prevent redundant model calls (only if cache contains findings)
        snippet_hash = hashlib.md5(code_snippet.encode("utf-8")).hexdigest()
        if snippet_hash in self.cache and self.cache[snippet_hash].get("findings"):
            return self.cache[snippet_hash]

        active_model = status["active_model"]
        chunks = self._split_into_chunks(code_snippet)
        all_vulnerabilities = []

        lines = code_snippet.splitlines()

        for chunk in chunks:
            chunk_code = chunk["code"]
            start_line_num = chunk["start_line"]
            chunk_lines = chunk_code.splitlines()

            # Format code snippet with line numbers for exact LLM line attribution
            numbered_code = "\n".join(f"{start_line_num + i}: {line}" for i, line in enumerate(chunk_lines))

            prompt = f"""You are CodeShield, an expert source code security auditor.
Analyze the following source code ({filename}) for business logic flaws, IDOR / missing authorization checks, or sensitive data logging (credentials/tokens printed to logs).

Code (with line numbers):
```python
{numbered_code}
```

Instructions:
1. Identify logic security vulnerabilities in the code statements.
2. Do NOT flag code comments (lines starting with #). Only report line_number for executable code statements (def, print, return, etc.).
3. Respond strictly in valid JSON format:
{{
  "vulnerabilities": [
    {{
      "title": "Short Vulnerability Title",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "line_number": 33,
      "description": "Explanation of issue",
      "remediation": "Clear recommendation"
    }}
  ]
}}
If no vulnerabilities exist, return {{"vulnerabilities": []}}. Do NOT output markdown text outside JSON.
"""

            try:
                response = requests.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": active_model,
                        "prompt": prompt,
                        "stream": False,
                        "format": "json"
                    },
                    timeout=60.0
                )

                if response.status_code == 200:
                    result_json = response.json()
                    raw_response = result_json.get("response", "{}").strip()
                    print(f"\n[CodeShield AI] Ollama Raw Response Received ({len(raw_response)} bytes)")
                    
                    # Strip markdown code blocks if wrapped by model
                    if raw_response.startswith("```"):
                        raw_response = re.sub(r'^```(?:json)?\s*', '', raw_response)
                        raw_response = re.sub(r'\s*```$', '', raw_response)

                    try:
                        parsed = json.loads(raw_response)
                        vuls = parsed.get("vulnerabilities", [])
                        for v in vuls:
                            v_line = int(v.get("line_number", 1))
                            # If line lands on comment or empty line, push to next executable line
                            if 1 <= v_line <= len(lines):
                                line_txt = lines[v_line - 1].strip()
                                if line_txt.startswith("#") or not line_txt:
                                    v_line += 1

                            v["line_number"] = max(1, min(len(lines), v_line))
                            v["rule_id"] = "codeshield-ai-guard"
                            v["finding_type"] = "vulnerability"
                            v["severity"] = v.get("severity", "HIGH").upper()
                            all_vulnerabilities.append(v)
                    except Exception as parse_err:
                        print(f"[CodeShield AI Warning] JSON Parse error: {parse_err}")
                else:
                    print(f"[CodeShield AI Warning] Ollama HTTP status: {response.status_code}")
            except Exception as req_err:
                print(f"[CodeShield AI Exception] Ollama request failed: {req_err}")

        res = {
            "ai_enabled": True,
            "model_used": active_model,
            "findings": all_vulnerabilities
        }
        # Only cache non-empty audit results to prevent caching temporary empty responses
        if all_vulnerabilities:
            self.cache[snippet_hash] = res
        return res
