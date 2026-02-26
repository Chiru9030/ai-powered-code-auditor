# AI-Powered Code Auditor

A DevSecOps tool designed to integrate directly into CI/CD pipelines (like GitHub Actions) to automatically reject insecure Pull Requests before they are merged into the main branch.

## Architecture
This acts as a Webhook receiver. When a developer creates a PR, the code diff is sent to this auditor. It uses Regex and Machine Learning Natural Language heuristics to identify semantic vulnerabilities, such as hardcoded AWS keys, obvious SQL injection vulnerabilities (string concatenation in database queries), and insecure library usage (like `pickle.loads`).

## Usage
```bash
python auditor.py
```
