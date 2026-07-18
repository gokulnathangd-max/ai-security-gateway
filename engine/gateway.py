import ast
import os
import json
import numpy as np

class VulnerabilityASTVisitor(ast.NodeVisitor):
    def __init__(self, banned_calls=None):
        self.stats = {
            "total_nodes": 0,
            "loops": 0,
            "functions": 0,
            "strings": 0
        }
        self.findings = []
        self.local_vars = {}
        self.banned_calls = banned_calls or []

    def visit(self, node):
        self.stats["total_nodes"] += 1
        # Track loop constructs
        if isinstance(node, (ast.For, ast.While)):
            self.stats["loops"] += 1
        # Track function constructs
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.stats["functions"] += 1
        # Track string constants and f-strings
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            self.stats["strings"] += 1
        elif isinstance(node, ast.JoinedStr):
            self.stats["strings"] += 1

        super().visit(node)

    def visit_Assign(self, node):
        # Trace variable assignments to detect if a variable stores a dynamic string
        is_dynamic = self._is_dynamic_string(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.local_vars[target.id] = is_dynamic
        self.generic_visit(node)

    def _is_dynamic_string(self, node) -> bool:
        """
        Recursively checks if a node represents a dynamic string layout:
        - Binary addition (+) of strings
        - String formatting via modulo (%)
        - f-strings (ast.JoinedStr)
        - Method calls to .format()
        - Reference to a variable containing a dynamic string
        """
        if node is None:
            return False

        # Variable resolution
        if isinstance(node, ast.Name):
            return self.local_vars.get(node.id, False)

        # f-strings
        if isinstance(node, ast.JoinedStr):
            return True

        # Binary addition (+) or modulo (%)
        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)):
                # If either side is dynamic or a string, we treat the combination as dynamic
                return (self._is_dynamic_string(node.left) or 
                        self._is_dynamic_string(node.right) or
                        self._is_string_literal(node.left) or 
                        self._is_string_literal(node.right))

        # Call to .format()
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                # Ensure the format is called on a string (either literal or dynamic)
                return (self._is_string_literal(node.func.value) or 
                        self._is_dynamic_string(node.func.value))

        return False

    def _is_string_literal(self, node) -> bool:
        """Checks if a node is a simple static string literal."""
        return isinstance(node, ast.Constant) and isinstance(node.value, str)

    def visit_Call(self, node):
        # 1. Catch CWE-94 (Remote Code Execution) via eval() or exec()
        if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
            self.findings.append({
                "cwe": "CWE-94",
                "severity": "CRITICAL",
                "message": f"Insecure call to '{node.func.id}()' detected.",
                "line": getattr(node, "lineno", None)
            })

        # 2. Catch CWE-89 (SQL Injection) via .execute() with dynamic string first argument
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "execute":
            if node.args:
                first_arg = node.args[0]
                if self._is_dynamic_string(first_arg):
                    self.findings.append({
                        "cwe": "CWE-89",
                        "severity": "HIGH",
                        "message": "Unparameterized dynamic string query execution detected.",
                        "line": getattr(node, "lineno", None)
                    })

        # 3. Catch CWE-22 (Path Traversal) via open() with dynamic string first argument
        elif (isinstance(node.func, ast.Name) and node.func.id == "open") or \
             (isinstance(node.func, ast.Attribute) and node.func.attr == "open"):
            if node.args:
                first_arg = node.args[0]
                if self._is_dynamic_string(first_arg):
                    self.findings.append({
                        "cwe": "CWE-22",
                        "severity": "MEDIUM",
                        "message": "Path traversal risk: file open() with dynamic string path.",
                        "line": getattr(node, "lineno", None)
                    })

        # 4. Catch CWE-78 (OS Command Injection) via system/subprocess call with dynamic argument
        else:
            is_os_system = False
            is_subprocess = False
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == "os" and node.func.attr == "system":
                    is_os_system = True
                elif node.func.value.id == "subprocess" and node.func.attr in ("run", "Popen", "call", "check_output", "getoutput"):
                    is_subprocess = True
            elif isinstance(node.func, ast.Name) and node.func.id == "system":
                is_os_system = True

            if (is_os_system or is_subprocess) and node.args:
                if self._is_dynamic_string(node.args[0]):
                    self.findings.append({
                        "cwe": "CWE-78",
                        "severity": "CRITICAL",
                        "message": "Command injection risk: OS process spawn with dynamic string commands.",
                        "line": getattr(node, "lineno", None)
                    })

        # 6. Catch CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
        is_weak_crypto = False
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "hashlib" and node.func.attr in ("md5", "sha1"):
                is_weak_crypto = True
        elif isinstance(node.func, ast.Name) and node.func.id in ("md5", "sha1"):
            is_weak_crypto = True

        if is_weak_crypto:
            self.findings.append({
                "cwe": "CWE-327",
                "severity": "MEDIUM",
                "message": "Use of risky or broken cryptographic algorithm (MD5/SHA-1) detected.",
                "line": getattr(node, "lineno", None)
            })

        # 7. Catch CWE-295 (Improper Certificate Validation)
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self.findings.append({
                    "cwe": "CWE-295",
                    "severity": "HIGH",
                    "message": "Improper certificate validation: SSL verification is disabled (verify=False).",
                    "line": getattr(node, "lineno", None)
                })

        # 5. Check JSON-based custom rules (e.g. CWE-502 banned serialization)
        for call in self.banned_calls:
            matched = False
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                if node.func.value.id == call.get("module") and node.func.attr == call.get("function"):
                    matched = True
            elif isinstance(node.func, ast.Name):
                if node.func.id == call.get("function"):
                    matched = True

            if matched:
                self.findings.append({
                    "cwe": call.get("cwe", "CWE-Custom"),
                    "severity": call.get("severity", "HIGH"),
                    "message": call.get("message", "Custom policy: banned call detected."),
                    "line": getattr(node, "lineno", None)
                })

        self.generic_visit(node)


class ProductionGatewayEngine:
    def __init__(self, rules_path: str = "rules/rules_config.json"):
        self.banned_calls = []
        if os.path.exists(rules_path):
            try:
                with open(rules_path, "r") as f:
                    config = json.load(f)
                    self.banned_calls = config.get("banned_calls", [])
            except Exception:
                pass

    def analyze_source(self, source_code: str, filename: str = "unknown.py") -> dict:
        try:
            tree = ast.parse(source_code)
        except SyntaxError as e:
            return {
                "filename": filename,
                "status": "REJECTED",
                "ai_confidence_score": 0.0,
                "metrics": {
                    "line_length_variance": 0.0,
                    "total_nodes": 0,
                    "loops": 0,
                    "functions": 0,
                    "strings": 0,
                    "string_to_node_ratio": 0.0
                },
                "findings": [{
                    "cwe": "SyntaxError",
                    "severity": "CRITICAL",
                    "message": f"Failed to parse AST: {str(e)}",
                    "line": e.lineno
                }]
            }

        # Visit AST
        visitor = VulnerabilityASTVisitor(banned_calls=self.banned_calls)
        visitor.visit(tree)

        # Calculate Line Length Variance (NumPy)
        lines = source_code.splitlines()
        line_lengths = [len(line) for line in lines]
        line_length_variance = float(np.var(line_lengths)) if line_lengths else 0.0

        # Calculate String-to-Node Ratio
        total_nodes = visitor.stats["total_nodes"]
        strings = visitor.stats["strings"]
        string_to_node_ratio = float(strings / total_nodes) if total_nodes > 0 else 0.0

        # Dynamic AI Confidence Score calculation
        variance_weight = 1.0 / (1.0 + (line_length_variance / 500.0))
        density_weight = min(string_to_node_ratio * 4.0, 1.0)
        ai_confidence_score = float(0.4 * variance_weight + 0.6 * density_weight)
        ai_confidence_score = round(min(max(ai_confidence_score, 0.0), 1.0), 4)

        # Determine gateway decision
        status = "PASSED"
        if visitor.findings:
            status = "REJECTED"

        return {
            "filename": filename,
            "status": status,
            "ai_confidence_score": ai_confidence_score,
            "metrics": {
                "line_length_variance": round(line_length_variance, 4),
                "total_nodes": total_nodes,
                "loops": visitor.stats["loops"],
                "functions": visitor.stats["functions"],
                "strings": strings,
                "string_to_node_ratio": round(string_to_node_ratio, 4)
            },
            "findings": visitor.findings
        }
