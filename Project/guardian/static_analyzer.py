"""
Adaptive SSRF Guardian - Static Code Analyzer
Scans Python source files for SSRF vulnerability patterns using AST + regex.
"""

import ast
import os
import re


class Finding:
    """A single static analysis finding."""

    def __init__(self, file, line, severity, pattern, description):
        self.file = file
        self.line = line
        self.severity = severity
        self.pattern = pattern
        self.description = description

    def to_dict(self):
        return {
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "pattern": self.pattern,
            "description": self.description,
        }


# ── Dangerous function call patterns ────────────────────────

DANGEROUS_CALLS = {
    # (module_or_obj, function_name): (severity, description)
    ("requests", "get"):       ("HIGH", "requests.get() with potentially unsanitized input"),
    ("requests", "post"):      ("HIGH", "requests.post() with potentially unsanitized input"),
    ("requests", "put"):       ("MEDIUM", "requests.put() with potentially unsanitized input"),
    ("requests", "delete"):    ("MEDIUM", "requests.delete() with potentially unsanitized input"),
    ("requests", "head"):      ("MEDIUM", "requests.head() with potentially unsanitized input"),
    ("requests", "request"):   ("HIGH", "requests.request() with potentially unsanitized input"),
    ("urllib", "urlopen"):     ("HIGH", "urllib.urlopen() with potentially unsanitized input"),
    ("urllib.request", "urlopen"): ("HIGH", "urllib.request.urlopen() with unsanitized input"),
    ("http.client", "HTTPConnection"): ("MEDIUM", "Direct HTTP connection creation"),
    ("httplib", "HTTPConnection"):     ("MEDIUM", "Direct HTTP connection creation"),
}

# ── Regex patterns for additional detection ──────────────────

REGEX_PATTERNS = [
    {
        "pattern": r'requests\.(get|post|put|delete|head|patch)\s*\(\s*[a-zA-Z_]',
        "severity": "HIGH",
        "description": "HTTP request with variable URL (potential SSRF vector)",
    },
    {
        "pattern": r'urllib\.request\.urlopen\s*\(\s*[a-zA-Z_]',
        "severity": "HIGH",
        "description": "urllib.urlopen with variable URL (potential SSRF vector)",
    },
    {
        "pattern": r'request\.(args|form|json)\s*\.?\s*(get\s*\(|\.|\[).*url',
        "severity": "HIGH",
        "description": "User input used to construct URL parameter",
    },
    {
        "pattern": r'(url|uri|endpoint|target)\s*=\s*request\.',
        "severity": "HIGH",
        "description": "URL directly assigned from user request",
    },
    {
        "pattern": r'f["\']https?://.*\{.*request\.',
        "severity": "MEDIUM",
        "description": "F-string URL with user input interpolation",
    },
    {
        "pattern": r'\.format\(.*request\.',
        "severity": "MEDIUM",
        "description": "String format with user input for URL construction",
    },
    {
        "pattern": r'redirect\s*\(\s*[a-zA-Z_]',
        "severity": "MEDIUM",
        "description": "Open redirect with variable URL",
    },
]


class SSRFASTVisitor(ast.NodeVisitor):
    """AST visitor that detects SSRF-prone function calls."""

    def __init__(self, filename):
        self.filename = filename
        self.findings = []

    def visit_Call(self, node):
        func = node.func

        # Handle attribute calls: requests.get(...)
        if isinstance(func, ast.Attribute):
            obj_name = self._get_name(func.value)
            method_name = func.attr

            key = (obj_name, method_name)
            if key in DANGEROUS_CALLS:
                severity, desc = DANGEROUS_CALLS[key]

                # Check if the first argument is a variable (not a string literal)
                if node.args and not isinstance(node.args[0], ast.Constant):
                    self.findings.append(Finding(
                        file=self.filename,
                        line=node.lineno,
                        severity=severity,
                        pattern=f"{obj_name}.{method_name}(variable)",
                        description=f"{desc} — first argument is a variable, not a constant URL",
                    ))

        self.generic_visit(node)

    def _get_name(self, node):
        if isinstance(node, ast.Name):
            return node.id
        elif isinstance(node, ast.Attribute):
            parent = self._get_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""


def scan_file(filepath):
    """Scan a single Python file for SSRF patterns."""
    findings = []

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            source = f.read()
    except (IOError, OSError):
        return findings

    # ── AST Analysis ─────────────────────────────────────────
    try:
        tree = ast.parse(source, filename=filepath)
        visitor = SSRFASTVisitor(filepath)
        visitor.visit(tree)
        findings.extend(visitor.findings)
    except SyntaxError:
        pass  # skip files with syntax errors

    # ── Regex Analysis ───────────────────────────────────────
    lines = source.split("\n")
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        for rp in REGEX_PATTERNS:
            if re.search(rp["pattern"], line, re.IGNORECASE):
                # Avoid duplicate findings from AST
                already_found = any(
                    f.line == i and f.file == filepath for f in findings
                )
                if not already_found:
                    findings.append(Finding(
                        file=filepath,
                        line=i,
                        severity=rp["severity"],
                        pattern=rp["pattern"][:60],
                        description=rp["description"],
                    ))

    return findings


def scan_directory(directory):
    """Scan all Python files in a directory recursively."""
    all_findings = []

    for root, dirs, files in os.walk(directory):
        # Skip virtual environments and hidden directories
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("venv", "__pycache__", "node_modules")]

        for fname in files:
            if fname.endswith(".py"):
                filepath = os.path.join(root, fname)
                findings = scan_file(filepath)
                all_findings.extend(findings)

    return all_findings


def scan_project(project_dir=None):
    """Scan the entire project for SSRF vulnerabilities."""
    if project_dir is None:
        project_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    findings = scan_directory(project_dir)
    return [f.to_dict() for f in findings]
