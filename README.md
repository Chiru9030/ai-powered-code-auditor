# AI-Powered Code Auditor

A DevSecOps tool designed to integrate directly into CI/CD pipelines (like GitHub Actions) to automatically reject insecure Pull Requests before they are merged into the main branch.

## 📖 Complete Brief
The AI-Powered Code Auditor acts as a gatekeeper for your repositories. By functioning as a Webhook receiver, it intercepts code diffs whenever a developer creates a Pull Request. It then analyzes the code snippet using a combination of heuristic rules (Regular Expressions) and simulated machine learning techniques to identify critical security flaws such as:
- **Hardcoded Secrets:** API keys, passwords, and tokens.
- **SQL Injection:** Unsafe string concatenation in database queries.
- **Insecure Deserialization:** Usage of unsafe loaders like `pickle.loads` or `yaml.unsafe_load`.

If vulnerabilities are detected, the tool generates a denial report and blocks the merge process, ensuring code hygiene early in the development lifecycle.

## ✨ Features
- **Automated Scanning:** Instant feedback on Pull Requests.
- **Rule-Based Engine:** Easily extensible heuristic rules for catching common flaws.
- **Simulated CI/CD Integration:** Ready to be hooked into existing DevOps pipelines.
- **Detailed Reporting:** Outputs precise line numbers and vulnerability types for quick remediation.

## 🛠 Prerequisites
- Python 3.x

## 🚀 How to Run

1. **Navigate to the core directory:**
   ```bash
   cd ./ai-powered-code-auditor/
   ```

2. **Execute the auditor script:**
   ```bash
   python3 auditor.py
   ```

3. **Expected Output:**
   The script contains a mock GitHub webhook payload processing a vulnerable piece of code. Running the file will simulate an incoming PR, scan the dummy payload, and output a detailed JSON report of the blocked merge due to discovered vulnerabilities (like hardcoded keys and SQL injection in `database.py`).
