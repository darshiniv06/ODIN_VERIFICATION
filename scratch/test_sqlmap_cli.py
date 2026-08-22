import subprocess

req_content = (
    "POST /rest/user/login HTTP/1.1\n"
    "Host: 127.0.0.1:3000\n"
    "Content-Type: application/json\n"
    "Content-Length: 39\n"
    "\n"
    '{"email": "altest", "password": "test"}\n'
)

req_file = "scratch/juice-login-test.txt"
with open(req_file, "w") as f:
    f.write(req_content)

print("=== TEST 1: sqlmap -r juice-login-test.txt -p email ===")
cmd1 = [
    "python", "-c",
    "import sys, os; sys.path.insert(0, r'C:\\Users\\somis\\.gemini\\antigravity\\scratch\\ai_vuln_verifier'); from app.config import settings; sys.path.insert(0, os.path.dirname(str(settings.SQLMAP_API_SCRIPT))); from sqlmap import main; sys.argv=['sqlmap', '-r', r'C:\\Users\\somis\\.gemini\\antigravity\\scratch\\ai_vuln_verifier\\scratch\\juice-login-test.txt', '-p', 'email', '--ignore-code=401', '--dbms=SQLite', '--technique=B', '--flush-session', '--batch']; main()"
]
res1 = subprocess.run(cmd1, capture_output=True, text=True)
print("Return code:", res1.returncode)
print("STDOUT 1:\n", res1.stdout)

print("\n=== TEST 2: sqlmap -r juice-login-test.txt (without -p email) ===")
cmd2 = [
    "python", "-c",
    "import sys, os; sys.path.insert(0, r'C:\\Users\\somis\\.gemini\\antigravity\\scratch\\ai_vuln_verifier'); from app.config import settings; sys.path.insert(0, os.path.dirname(str(settings.SQLMAP_API_SCRIPT))); from sqlmap import main; sys.argv=['sqlmap', '-r', r'C:\\Users\\somis\\.gemini\\antigravity\\scratch\\ai_vuln_verifier\\scratch\\juice-login-test.txt', '--ignore-code=401', '--dbms=SQLite', '--technique=B', '--flush-session', '--batch']; main()"
]
res2 = subprocess.run(cmd2, capture_output=True, text=True)
print("Return code:", res2.returncode)
print("STDOUT 2:\n", res2.stdout)
