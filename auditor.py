import re
import json

# Mock ML/Heuristic rule definitions
SECURITY_RULES = {
    "HARDCODED_SECRET": r'(?i)(api_key|secret|password|token)\s*=\s*["\'][a-zA-Z0-9_\-]+["\']',
    "SQL_INJECTION": r'(?i)SELECT\s+.*FROM\s+.*\s+WHERE\s+.*\s*=\s*.*\+.*',
    "INSECURE_DESERIALIZATION": r'(?i)(pickle\.loads|yaml\.unsafe_load)'
}

def analyze_code_snippet(code, filename):
    print(f"[*] AI Auditor scanning {filename}...")
    findings = []
    lines = code.split('\n')
    
    for i, line in enumerate(lines):
        for rule_name, pattern in SECURITY_RULES.items():
            if re.search(pattern, line):
                findings.append({
                    "file": filename,
                    "line": i + 1,
                    "vulnerability": rule_name,
                    "snippet": line.strip()
                })
                
    return findings

def mock_github_webhook():
    # Simulating a Pull Request payload containing a code diff
    print("[+] Received Webhook: Pull Request #42")
    vulnerable_code_example = """
def connect_to_db(user_input):
    # This is bad
    api_key = "sk_live_123456789abcdef"
    query = "SELECT * FROM users WHERE username = " + user_input
    execute(query)
    """
    
    report = analyze_code_snippet(vulnerable_code_example, "database.py")
    
    if report:
        print(f"[!] DANGER: Denying Pull Request. Found {len(report)} vulnerabilities!")
        print(json.dumps(report, indent=2))
    else:
        print("[+] Code looks secure. Approving Pull Request.")

if __name__ == "__main__":
    mock_github_webhook()
