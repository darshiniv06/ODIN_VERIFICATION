from app.models.database import SessionLocal
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel
from app.models.verification_result import VerificationResultModel
from app.ingestion.burp_parser import BurpParser
from app.normalization.normalizer import Normalizer

db = SessionLocal()

# Clear old stale findings from DB
db.query(VerificationResultModel).delete()
db.query(VerificationRequestModel).delete()
db.query(FindingModel).delete()
db.commit()

xml_content = """This XML file does not appear to have any style information associated with it. The document tree is shown below.
<issues burpVersion="2024.10.6" exportTime="Mon Aug 17 17:50:40 UTC 2026">
<issue>
<serialNumber>8172940153762018834</serialNumber>
<type>2097408</type>
<name>Cross-site scripting (reflected)</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path><![CDATA[ /rest/products/search ]]></path>
<location><![CDATA[ /rest/products/search [q parameter] ]]></location>
<severity>High</severity>
<confidence>Firm</confidence>
<requestresponse>
<request method="GET" base64="true"><![CDATA[ R0VUIC9yZXN0L3Byb2R1Y3RzL3NlYXJjaD9xPSUzQ3NjcmlwdCUzRWFsZXJ0KDEpJTNDJTJGc2NyaXB0JTNFIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KDQo= ]]></request>
</requestresponse>
</issue>
<issue>
<serialNumber>5013982744019338271</serialNumber>
<type>1049088</type>
<name>SQL injection</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path><![CDATA[ /rest/user/login ]]></path>
<location><![CDATA[ /rest/user/login [email parameter] ]]></location>
<severity>High</severity>
<confidence>Tentative</confidence>
<requestresponse>
<request method="POST" base64="true"><![CDATA[ UE9TVCAvcmVzdC91c2VyL2xvZ2luIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQoNCnsiZW1haWwiOiJhZG1pbkBqdWljZS1zaC5vcCIsInBhc3N3b3JkIjoidGVzdCJ9 ]]></request>
</requestresponse>
</issue>
</issues>"""

parser = BurpParser()
raw_findings = parser.parse(xml_content)
print(f"Parsed {len(raw_findings)} raw findings.")

for idx, raw_f in enumerate(raw_findings, start=1):
    f_obj = Normalizer.normalize_finding(raw_f, idx)
    req_obj = Normalizer.create_verification_request(f_obj)
    db.add(f_obj)
    db.flush()
    db.add(req_obj)

db.commit()

# Query DB again
all_f = db.query(FindingModel).all()
print(f"\nTotal Fresh Findings in DB: {len(all_f)}")
for f in all_f:
    print(f"  ID: {f.finding_id} | Title: {f.title} | Scanner: {f.scanner} | Param: {f.parameter} | URL: {f.url}")
