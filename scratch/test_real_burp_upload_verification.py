import io
from fastapi.testclient import TestClient
from app.main import app
from app.models.database import SessionLocal
from app.models.finding import FindingModel
from app.models.verification_request import VerificationRequestModel

EXACT_BURP_XML_ORIGINAL = """This XML file does not appear to have any style information associated with it. The document tree is shown below.
<issues burpVersion="2024.10.6" exportTime="Mon Aug 17 17:50:40 UTC 2026">
<issue>
<serialNumber>8172940153762018834</serialNumber>
<type>2097408</type>
<name>Cross-site scripting (reflected)</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path>
<![CDATA[ /rest/products/search ]]>
</path>
<location>
<![CDATA[ /rest/products/search [q parameter] ]]>
</location>
<severity>High</severity>
<confidence>Firm</confidence>
<issueBackground>
<![CDATA[ Reflected cross-site scripting vulnerabilities arise when data is copied from a request and echoed into the application's immediate response in an unsafe way. An attacker can use the vulnerability to construct a request which, if issued by another application user, will cause JavaScript code supplied by the attacker to execute within the user's browser in the context of that user's session with the application. ]]>
</issueBackground>
<remediationBackground>
<![CDATA[ The most effective way to avoid reflected cross-site scripting vulnerabilities is to encode all user-controllable data output by the application, in the context in which it is output (HTML body, HTML attribute, JavaScript, etc.). ]]>
</remediationBackground>
<issueDetail>
<![CDATA[ The value of the <b>q</b> request parameter is copied into the application's response without being encoded or validated. The payload <b>&lt;script&gt;alert(1)&lt;/script&gt;</b> was submitted in the q parameter, and the response reflected the unmodified value. ]]>
</issueDetail>
<requestresponse>
<request method="GET" base64="true">
<![CDATA[ R0VUIC9yZXN0L3Byb2R1Y3RzL3NlYXJjaD9xPSUzQ3NjcmlwdCUzRWFsZXJ0KDEpJTNDJTJGc2NyaXB0JTNFIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uLCB0ZXh0L3BsYWluLCAqLyoNCkFjY2VwdC1MYW5ndWFnZTogZW4tVVMsZW47cT0wLjkNClVzZXItQWdlbnQ6IE1vemlsbGEvNS4wIChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQpIEFwcGxlV2ViS2l0LzUzNy4zNiAoS0hUTUwsIGxpa2UgR2Vja28pIENocm9tZS8xMjguMC4wLjAgU2FmYXJpLzUzNy4zNg0KUmVmZXJlcjogaHR0cDovL2xvY2FsaG9zdDozMDAwLyMvc2VhcmNoP3E9JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0UNCkNvbm5lY3Rpb246IGNsb3NlDQoNCg== ]]>
</request>
<response base64="true">
<![CDATA[ SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgNCkNvbnRlbnQtTGVuZ3RoOiAxODcNCkNvbm5lY3Rpb246IGNsb3NlDQoNCnsic3RhdHVzIjoic3VjY2VzcyIsImRhdGEiOltdLCJlcnJvciI6bnVsbCwicXVlcnkiOiI8c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+IiwibWVzc2FnZSI6Ik5vIHByb2R1Y3RzIG1hdGNoZWQgdGhlIHF1ZXJ5IDxzY3JpcHQ+YWxlcnQoMSk8L3NjcmlwdD4ifQ== ]]>
</response>
<responseRedirected>false</responseRedirected>
</requestresponse>
</issue>
<issue>
<serialNumber>5013982744019338271</serialNumber>
<type>1049088</type>
<name>SQL injection</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path>
<![CDATA[ /rest/user/login ]]>
</path>
<location>
<![CDATA[ /rest/user/login [email parameter] ]]>
</location>
<severity>High</severity>
<confidence>Tentative</confidence>
<issueBackground>
<![CDATA[ SQL injection vulnerabilities arise when user-controllable data is incorporated into database SQL queries in an unsafe manner. An attacker can supply crafted input to break out of the data context in which their input appears and interfere with the structure of the surrounding query. ]]>
</issueBackground>
<remediationBackground>
<![CDATA[ The most effective way to prevent SQL injection attacks is to use parameterized queries for all database access. ]]>
</remediationBackground>
<issueDetail>
<![CDATA[ The <b>email</b> JSON parameter appears to be vulnerable to SQL injection attacks. The payload <b>' OR 1=1--</b> was submitted in the email parameter, and the application returned a successful authentication response, indicating that the injected condition altered the query logic and bypassed authentication. ]]>
</issueDetail>
<requestresponse>
<request method="POST" base64="true">
<![CDATA[ UE9TVCAvcmVzdC91c2VyL2xvZ2luIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQpBY2NlcHQ6IGFwcGxpY2F0aW9uL2pzb24sIHRleHQvcGxhaW4sICovKg0KQ29udGVudC1MZW5ndGg6IDYxDQpPcmlnaW46IGh0dHA6Ly9sb2NhbGhvc3Q6MzAwMA0KUmVmZXJlcjogaHR0cDovL2xvY2FsaG9zdDozMDAwLyMvbG9naW4NCkNvbm5lY3Rpb246IGNsb3NlDQoNCnsiZW1haWwiOiJhZG1pbkBqdWljZS1zaC5vcCcgT1IgMT0xLS0iLCJwYXNzd29yZCI6IndoYXRldmVyIn0= ]]>
</request>
<response base64="true">
<![CDATA[ SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb247IGNoYXJzZXQ9dXRmLTgNCkNvbnRlbnQtTGVuZ3RoOiA0MTINCkNvbm5lY3Rpb246IGNsb3NlDQoNCnsiYXV0aGVudGljYXRpb24iOnsidG9rZW4iOiJleUpoYkdjaU9pSlNVekkxTmlJc0luUjVjQ0k2SWtwWFZDSjkuZXlKemRHRjBkWE1pT2lKemRXTmpaWE56SWl3aVpHRjBZU0k2ZXlKcFpDSTZNU3dpWlcxaGFXd2lPaUpoWkcxcGJrQnFkV2xqZlEuc2lnIiwiYmlkIjoxLCJ1bWFpbCI6ImFkbWluQGp1aWNlLXNoLm9wIn19 ]]>
</response>
<responseRedirected>false</responseRedirected>
</requestresponse>
</issue>
<issue>
<serialNumber>3399481027561904452</serialNumber>
<type>6291456</type>
<name>File path traversal</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path>
<![CDATA[ /ftp/..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd ]]>
</path>
<location>
<![CDATA[ /ftp/{filename} [filename parameter] ]]>
</location>
<severity>High</severity>
<confidence>Firm</confidence>
<issueBackground>
<![CDATA[ File path traversal vulnerabilities arise when user-controllable data is used to construct a path to a file that is subsequently retrieved by the application, without adequate sanitization of directory traversal sequences. ]]>
</issueBackground>
<remediationBackground>
<![CDATA[ The most effective way to prevent file path traversal vulnerabilities is to avoid passing user-supplied input directly to filesystem APIs. Canonicalize and validate the resulting path against an allow-list of permitted directories. ]]>
</remediationBackground>
<issueDetail>
<![CDATA[ The filename request parameter appears to be vulnerable to file path traversal attacks. The payload <b>../../../../../../etc/passwd</b> was submitted, and the response contained the contents of the /etc/passwd file, confirming the vulnerability. ]]>
</issueDetail>
<requestresponse>
<request method="GET" base64="true">
<![CDATA[ R0VUIC9mdHAvLi4lMmYuLiUyZi4uJTJmLi4lMmYuLiUyZi4uJTJmZXRjJTJmcGFzc3dkIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQWNjZXB0OiAqLyoNClVzZXItQWdlbnQ6IE1vemlsbGEvNS4wIChYMTE7IExpbnV4IHg4Nl82NCkgQXBwbGVXZWJLaXQvNTM3LjM2IChLSFRNTCwgbGlrZSBHZWNrbykgQ2hyb21lLzEyOC4wLjAuMCBTYWZhcmlvNTM3LjM2DQpDb25uZWN0aW9uOiBjbG9zZQ0KDQo= ]]>
</request>
<response base64="true">
<![CDATA[ SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IHRleHQvcGxhaW47IGNoYXJzZXQ9VVRGLTgNCkNvbnRlbnQtTGVuZ3RoOiA5MA0KQ29ubmVjdGlvbjogY2xvc2UNCg0Kcm9vdDp4OjA6MDpyb290Oi9yb290Oi9iaW4vYmFzaA0KZGFlbW9uOng6MToxOmRhZW1vbjovdXNyL3NiaW46L3Vzci9zYmluL25vbG9naW4NCg== ]]>
</response>
<responseRedirected>false</responseRedirected>
</requestresponse>
</issue>
<issue>
<serialNumber>9982012734501982221</serialNumber>
<type>1049088</type>
<name>SQL injection</name>
<host ip="127.0.0.1">http://localhost:3000</host>
<path>
<![CDATA[ /assets/public/images/products/apple_juice.jpg ]]>
</path>
<location>
<![CDATA[ /assets/public/images/products/apple_juice.jpg [ver parameter] ]]>
</location>
<severity>Medium</severity>
<confidence>Tentative</confidence>
<issueBackground>
<![CDATA[ SQL injection vulnerabilities arise when user-controllable data is incorporated into database SQL queries in an unsafe manner. ]]>
</issueBackground>
<remediationBackground>
<![CDATA[ The most effective way to prevent SQL injection attacks is to use parameterized queries for all database access. ]]>
</remediationBackground>
<issueDetail>
<![CDATA[ The <b>ver</b> parameter appears to be vulnerable to SQL injection attacks. The payload <b>'</b> was submitted in the ver parameter, and the response differed from the baseline request, indicating a possible SQL error. ]]>
</issueDetail>
<requestresponse>
<request method="GET" base64="true">
<![CDATA[ R0VUIC9hc3NldHMvcHVibGljL2ltYWdlcy9wcm9kdWN0cy9hcHBsZV9qdWljZS5qcGc/dmVyPTEnIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQWNjZXB0OiBpbWFnZS9hdmlmLGltYWdlL3dlYnAsKi8qDQpSZWZlcmVyOiBodHRwOi8vbG9jYWxob3N0OjMwMDAvDQpDb25uZWN0aW9uOiBjbG9zZQ0KDQo= ]]>
</request>
<response base64="true">
<![CDATA[ SFRUUC8xLjEgNDA0IE5vdCBGb3VuZA0KQ29udGVudC1UeXBlOiB0ZXh0L2h0bWw7IGNoYXJzZXQ9VVRGLTgNCkNvbnRlbnQtTGVuZ3RoOiAxNTINCkNvbm5lY3Rpb246IGNsb3NlDQoNCjwhRE9DVFlQRSBodG1sPjxodG1sPjxoZWFkPjx0aXRsZT5FcnJvcjwvdGl0bGU+PC9oZWFkPjxib2R5PjxwcmU+Q2Fubm90IEdFVCAvYXNzZXRzL3B1YmxpYy9pbWFnZXMvcHJvZHVjdHMvYXBwbGVfanVpY2UuanBnP3Zlcj0xJiMzOTs8L3ByZT48L2JvZHk+PC9odG1sPg== ]]>
</response>
<responseRedirected>false</responseRedirected>
</requestresponse>
</issue>
</issues>"""

def test_upload_exact_original():
    client = TestClient(app)
    
    # Send request with scanner_type=Burp
    res = client.post(
        "/api/findings/upload?scanner_type=Burp",
        files={"file": ("exact_burp.xml", io.BytesIO(EXACT_BURP_XML_ORIGINAL.encode("utf-8")), "application/xml")}
    )
    
    print("Upload Response Status Code:", res.status_code)
    print("Upload Response JSON:", res.json())
    assert res.status_code == 200
    
    # Query database records
    db = SessionLocal()
    findings = db.query(FindingModel).order_by(FindingModel.id.asc()).all()
    print(f"\nTotal Findings in Database: {len(findings)}")
    
    # Filter for the newly imported findings (the last 4)
    last_4 = findings[-4:] if len(findings) >= 4 else findings
    for f in last_4:
        req = db.query(VerificationRequestModel).filter(VerificationRequestModel.finding_id == f.finding_id).first()
        param = req.verification_metadata.get("parameter") if (req and req.verification_metadata) else f.parameter
        print(f"ID: {f.finding_id} | Title: {f.title:<30} | Type: {f.vulnerability_type:<14} | Method: {f.method:<4} | Param: {param:<10} | Severity: {f.severity:<6} | Confidence: {f.confidence:<9} | URL: {f.url}")

if __name__ == "__main__":
    test_upload_exact_original()
