import sys
sys.path.insert(0, ".")
from app.ingestion.burp_parser import BurpParser
from app.models.database import SessionLocal
from app.models.finding import FindingModel

xml_1issue = (
    "This XML file does not appear to have any style information associated with it.\n"
    '<issues burpVersion="2024.10.6">\n'
    "<issue>\n"
    "<serialNumber>1</serialNumber>\n"
    "<name>Cross-site scripting (reflected)</name>\n"
    '<host ip="127.0.0.1">http://localhost:3000</host>\n'
    "<path>/rest/products/search</path>\n"
    "<location>/rest/products/search [q parameter]</location>\n"
    "<severity>High</severity>\n"
    "<confidence>Firm</confidence>\n"
    "</issue>\n"
    "</issues>"
)

p = BurpParser()
r1 = p.parse(xml_1issue)
print("1-issue XML -> BurpParser count:", len(r1))
for f in r1:
    print("  title:", f.get("title"), "| param:", f.get("parameter"), "| url:", f.get("url"))

print()

# Check current verifier.db for all records
db = SessionLocal()
all_f = db.query(FindingModel).all()
print("Current verifier.db FindingModel count:", len(all_f))
for f in all_f:
    print(f"  {f.finding_id} | {f.title!r} | {f.scanner} | {f.url} | param={f.parameter!r}")
