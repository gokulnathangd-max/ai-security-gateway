# AI Code Forensics & Security Gateway

A production-grade, AI-powered Static Application Security Testing (SAST) tool built in Python. This engine parses source code into an Abstract Syntax Tree (AST) to trace variables and identify insecure code patterns, coupled with an automated remediation module to secure code in real-time.

## Features
- **AST-Based Forensics**: Utilizes recursive AST parsing to trace variable scopes and detect vulnerabilities with high precision, minimizing false positives.
- **Auto-Remediation Engine**: Automatically refactors detected flaws, such as parameterizing SQL strings and upgrading insecure cryptographic hashes.
- **Predictive Analytics**: Uses NumPy to calculate structural "burstiness" and string-to-node density to compute an AI confidence score for detected threats.
- **Interactive Dashboard**: A responsive, glassmorphic web UI to analyze code, view AST metrics, and apply security fixes with a single click.
- **Pipeline Ready**: Includes GitHub Actions workflows and pre-commit hooks for Shift-Left security enforcement.

## Vulnerability Coverage (CWE)
| CWE | Description |
| :--- | :--- |
| **CWE-94** | Remote Code Execution (`eval()`, `exec()`) |
| **CWE-89** | SQL Injection (Dynamic string concatenation in `.execute()`) |
| **CWE-22** | Path Traversal (`open()` statement manipulation) |
| **CWE-78** | OS Command Injection (Unsafe `subprocess`/`os.system`) |
| **CWE-327** | Weak Cryptography (MD5, SHA1) |
| **CWE-295** | Improper Certificate Validation (`verify=False`) |
| **CWE-502** | Unsafe Deserialization (`pickle.loads()`) |

## Installation & Usage

### Setup
```bash
pip install -r requirements.txt
Run Automated Tests
python -m unittest discover -s tests/
Start Web Dashboard
uvicorn engine.app:app --host 127.0.0.1 --port 8000
Access the interface at http://127.0.0.1:8000/
CLI Scan
python -m engine.cli --path <YOUR_DIRECTORY> --sarif report.sarif
