import io
from fastapi.testclient import TestClient
from app.main import app

USER_XML_PREAMBLE = """This XML file does not appear to have any style information associated with it. The document tree is shown below.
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
<requestresponse>
<request method="GET" base64="true">
<![CDATA[ R0VUIC9yZXN0L3Byb2R1Y3RzL3NlYXJjaD9xPSUzQ3NjcmlwdCUzRWFsZXJ0KDEpJTNDJTJGc2NyaXB0JTNFIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQWNjZXB0OiBhcHBsaWNhdGlvbi9qc29uLCB0ZXh0L3BsYWluLCAqLyoNCkFjY2VwdC1MYW5ndWFnZTogZW4tVVMsZW47cT0wLjkNClVzZXItQWdlbnQ6IE1vemlsbGEvNS4wIChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQpIEFwcGxlV2ViS2l0LzUzNy4zNiAoS0hUTUwsIGxpa2UgR2Vja28pIENocm9tZS8xMjguMC4wLjAgU2FmYXJpLzUzNy4zNg0KUmVmZXJlcjogaHR0cDovL2xvY2FsaG9zdDozMDAwLyMvc2VhcmNoP3E9JTNDc2NyaXB0JTNFYWxlcnQoMSklM0MlMkZzY3JpcHQlM0UNCkNvbm5lY3Rpb246IGNsb3NlDQoNCg== ]]>
</request>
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
<requestresponse>
<request method="POST" base64="true">
<![CDATA[ UE9TVCAvcmVzdC91c2VyL2xvZ2luIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQpBY2NlcHQ6IGFwcGxpY2F0aW9uL2pzb24sIHRleHQvcGxhaW4sICovKg0KQ29udGVudC1MZW5ndGg6IDYxDQpPcmlnaW46IGh0dHA6Ly9sb2NhbGhvc3Q6MzAwMA0KUmVmZXJlcjogaHR0cDovL2xvY2FsaG9zdDozMDAwLyMvbG9naW4NCkNvbm5lY3Rpb246IGNsb3NlDQoNCnsiZW1haWwiOiJhZG1pbkBqdWljZS1zaC5vcCcgT1IgMT0xLS0iLCJwYXNzd29yZCI6IndoYXRldmVyIn0= ]]>
</request>
</requestresponse>
</issue>
</issues>"""

def test_api_upload_with_preamble():
    client = TestClient(app)
    file_bytes = USER_XML_PREAMBLE.encode("utf-8")
    
    # Upload with scanner_type="Text" to test auto-detection fallback
    response = client.post(
        "/api/findings/upload?scanner_type=Text",
        files={"file": ("report.xml", io.BytesIO(file_bytes), "application/xml")}
    )
    
    print("Response Status Code:", response.status_code)
    res_data = response.json()
    print("Response Data:", res_data)
    assert response.status_code == 200
    assert len(res_data["ids"]) == 2
    
    # Inspect ingested findings from GET /api/findings
    f_res = client.get("/api/findings")
    findings = f_res.json()
    latest_2 = findings[-2:]
    for f in latest_2:
        print(f"Ingested ID: {f['finding_id']} | Type: {f['vulnerability_type']} | Title: {f['title']} | Param: {f['parameter']} | URL: {f['url']}")

if __name__ == "__main__":
    test_api_upload_with_preamble()
