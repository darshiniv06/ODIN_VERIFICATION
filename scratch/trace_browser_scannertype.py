"""
READ-ONLY investigation script.
Simulates the exact browser JavaScript detection logic and traces the full upload request.
No code is modified.
"""
import sys, os, io, json
sys.path.insert(0, ".")

# ─────────────────────────────────────────────────────────
# CHECK 1: Which DB file the running app is actually using
# ─────────────────────────────────────────────────────────
from app.models.database import engine, SessionLocal
from app.models.finding import FindingModel

print("=" * 60)
print("CHECK 1 & 2: ACTUAL RUNNING DB")
print("=" * 60)
db_url = str(engine.url)
db_abs = os.path.abspath(db_url.replace("sqlite:///", "").replace("./", ""))
print(f"  SQLAlchemy URL : {db_url}")
print(f"  Absolute path  : {db_abs}")
print(f"  File exists    : {os.path.exists(db_abs)}")

db = SessionLocal()
all_f = db.query(FindingModel).all()
print(f"\n  Current DB FindingModel count: {len(all_f)}")
for f in all_f:
    print(f"    {f.finding_id} | {f.title} | {f.scanner} | {f.url} | param='{f.parameter}'")

# ─────────────────────────────────────────────────────────
# CHECK 2: Verify served app.js version from index.html
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("CHECK 15: SERVED app.js VERSION")
print("=" * 60)
import re
from fastapi.testclient import TestClient
from app.main import app as fastapi_app

client = TestClient(fastapi_app)
r_index = client.get("/")
match = re.search(r"app\.js\?v=([\d.]+)", r_index.text)
print(f"  index.html script tag: {match.group(0) if match else 'NOT FOUND'}")

# ─────────────────────────────────────────────────────────
# CHECK 3: Simulate FileReader.readAsText() and JS detection
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("CHECK 3–7: SIMULATING BROWSER JS scannerType DETECTION")
print("=" * 60)

# The exact preamble the browser sends (as the user's XML starts with this text)
PREAMBLE = (
    "This XML file does not appear to have any style information associated "
    "with it. The document tree is shown below.\n"
    '<issues burpVersion="2024.10.6" exportTime="Mon Aug 17 17:50:40 UTC 2026">\n'
    "<issue>\n"
    "<serialNumber>8172940153762018834</serialNumber>\n"
    "<name>Cross-site scripting (reflected)</name>\n"
    "<host ip=\"127.0.0.1\">http://localhost:3000</host>\n"
    "<location><![CDATA[ /rest/products/search [q parameter] ]]></location>\n"
    "</issue>\n"
    "</issues>"
)

text = PREAMBLE
lower = text.lower()

print(f"  First 120 chars of file text (as browser reads it):")
print(f"    {repr(text[:120])}")
print()

# Step A: JSON.parse attempt
json_parsed_ok = False
try:
    parsed = json.loads(text)
    json_parsed_ok = True
    print("  JSON.parse: SUCCEEDED (unexpected for XML)")
except Exception:
    print("  JSON.parse: THREW exception -> enters catch block")

# Step B: XML keyword detection (inside catch block)
print()
print("  Inside catch block — keyword detection:")
r1 = "<owaspzapreport" in lower
r2 = "<alertitem"      in lower
r3 = "<issues"         in lower
r4 = "<issue>"         in lower
r5 = "<issue "         in lower
r6 = "burpversion"     in lower

print(f'    lower.includes("<owaspzapreport") = {r1}')
print(f'    lower.includes("<alertitem")       = {r2}')
print(f'    lower.includes("<issues")           = {r3}   ← BURP TRIGGER')
print(f'    lower.includes("<issue>")           = {r4}')
print(f'    lower.includes("<issue ")           = {r5}')
print(f'    lower.includes("burpversion")       = {r6}   ← BURP TRIGGER')

if r1 or r2:
    scannerType = "ZAP"
elif r3 or r4 or r5 or r6:
    scannerType = "Burp"
else:
    scannerType = "Text"

print()
print(f"  >>> COMPUTED scannerType = \"{scannerType}\"")

# ─────────────────────────────────────────────────────────
# CHECK 4: backend route detection (double-check)
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("CHECK 4: BACKEND CONTENT-BASED DETECTION (routes_findings.py)")
print("=" * 60)
content_lower = PREAMBLE.lower()
if "<issues" in content_lower or "burpversion" in content_lower or "<issue>" in content_lower:
    backend_parser = "BurpParser (content-based override)"
elif "<owaspzapreport" in content_lower or "<alertitem>" in content_lower:
    backend_parser = "ZapParser (content-based override)"
elif scannerType.upper() == "BURP":
    backend_parser = "BurpParser (scanner_type param)"
elif scannerType.upper() == "ZAP":
    backend_parser = "ZapParser (scanner_type param)"
else:
    backend_parser = "FindingAnalyzer (TEXT fallback)"

print(f"  Backend parser that would be selected: {backend_parser}")

# ─────────────────────────────────────────────────────────
# CHECK 5: Reproduce exact browser upload with scanner_type=Burp
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("CHECK 10A: DIRECT UPLOAD WITH scanner_type=Burp (verify 4 findings)")
print("=" * 60)
res_burp = client.post(
    f"/api/findings/upload?scanner_type={scannerType}",
    files={"file": ("burp_export.xml", io.BytesIO(PREAMBLE.encode("utf-8")), "application/xml")}
)
print(f"  Request URL    : POST /api/findings/upload?scanner_type={scannerType}")
print(f"  HTTP Status    : {res_burp.status_code}")
resp_json = res_burp.json()
print(f"  Response JSON  : {resp_json}")
print(f"  IDs returned   : {resp_json.get('ids', [])}")
print(f"  Count returned : {len(resp_json.get('ids', []))}")

# ─────────────────────────────────────────────────────────
# CHECK 6: Reproduce with scanner_type=Text to show fallback
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("CHECK 10B: UPLOAD WITH scanner_type=Text (shows fallback behaviour)")
print("=" * 60)
res_text = client.post(
    "/api/findings/upload?scanner_type=Text",
    files={"file": ("burp_export.xml", io.BytesIO(PREAMBLE.encode("utf-8")), "application/xml")}
)
print(f"  Request URL    : POST /api/findings/upload?scanner_type=Text")
print(f"  HTTP Status    : {res_text.status_code}")
resp_text_json = res_text.json()
print(f"  Response JSON  : {resp_text_json}")
print(f"  IDs returned   : {resp_text_json.get('ids', [])}")
print(f"  Count returned : {len(resp_text_json.get('ids', []))}")

# ─────────────────────────────────────────────────────────
# SUMMARY
# ─────────────────────────────────────────────────────────
print()
print("=" * 60)
print("FINAL SUMMARY")
print("=" * 60)
print(f"  DB file in use                  : {db_abs}")
print(f"  DB contains N findings          : {len(all_f)}")
print(f"  Served app.js version           : {match.group(0) if match else 'NOT FOUND'}")
print(f"  Computed scannerType (JS logic) : {scannerType}")
print(f"  Backend parser selected         : {backend_parser}")
print(f"  Burp upload → findings returned : {len(resp_json.get('ids', []))}")
print(f"  Text upload → findings returned : {len(resp_text_json.get('ids', []))}")
