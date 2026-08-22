import base64
import pytest
from app.ingestion.burp_parser import BurpParser
from app.normalization.normalizer import Normalizer

SAMPLE_BURP_2024_XML = """<?xml version="1.0" encoding="UTF-8"?>
<issues burpVersion="2024.10.6">
    <issue>
        <serialNumber>1001</serialNumber>
        <type>1048832</type>
        <name>Reflected Cross-Site Scripting</name>
        <host ip="127.0.0.1">http://localhost:3000</host>
        <path>/rest/products/search?q=test</path>
        <location>/rest/products/search [q parameter]</location>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>Reflected XSS background</issueBackground>
        <issueDetail>Reflected XSS detail</issueDetail>
        <requestresponse>
            <request base64="true">R0VUIC9yZXN0L3Byb2R1Y3RzL3NlYXJjaD9xPXRlc3QgSFRUUC8xLjENCkhvc3Q6IGxvY2FsaG9zdDozMDAwDQpVc2VyLUFnZW50OiBNb3ppbGxhLzUuMA0KDQo=</request>
            <response base64="true">SFRUUC8xLjEgMjAwIE9LDQpDb250ZW50LVR5cGU6IGFwcGxpY2F0aW9uL2pzb24NCg0KeyJzdGF0dXMiOiJvayJ9</response>
        </requestresponse>
    </issue>
    <issue>
        <serialNumber>1002</serialNumber>
        <type>1048833</type>
        <name>SQL Injection</name>
        <host ip="127.0.0.1">http://localhost:3000</host>
        <path>/rest/user/login</path>
        <location>/rest/user/login [email parameter]</location>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>SQLi background</issueBackground>
        <issueDetail>SQLi detail</issueDetail>
        <requestresponse>
            <request base64="true">UE9TVCAvcmVzdC91c2VyL2xvZ2luIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQ29udGVudC1UeXBlOiBhcHBsaWNhdGlvbi9qc29uDQoNCnsiZW1haWwiOiJhZG1pbkBqdWljZS1zaC5vcCIsInBhc3N3b3JkIjoidGVzdCJ9</request>
            <response base64="true">SFRUUC8xLjEgNDAxIFVuYXV0aG9yaXplZA0KDQo=</response>
        </requestresponse>
    </issue>
    <issue>
        <serialNumber>1003</serialNumber>
        <type>1048834</type>
        <name>Cross-Site Request Forgery</name>
        <host ip="127.0.0.1">http://localhost:3000</host>
        <path>/profile/image/file</path>
        <location>/profile/image/file</location>
        <severity>Medium</severity>
        <confidence>Certain</confidence>
        <issueBackground>CSRF background</issueBackground>
        <issueDetail>CSRF detail</issueDetail>
        <requestresponse>
            <request base64="true">UE9TVCAvcHJvZmlsZS9pbWFnZS9maWxlIEhUVFAvMS4xDQpIb3N0OiBsb2NhbGhvc3Q6MzAwMA0KQ29va2llOiBzZXNzaW9uPXNlc3NfMTIzDQoNCnVybD1odHRwJTNBJTJGJTJGZXhhbXBsZS5jb20=</request>
            <response base64="true">SFRUUC8xLjEgMjAwIE9LDQoNCg==</response>
        </requestresponse>
    </issue>
    <issue>
        <serialNumber>1004</serialNumber>
        <type>1048835</type>
        <name>File Path Traversal</name>
        <host ip="127.0.0.1">http://localhost:3000</host>
        <path>/ftp/legal.md?file=..%2F..%2Fwind.ini</path>
        <location>/ftp/legal.md [file parameter]</location>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>Path traversal background</issueBackground>
        <issueDetail>Path traversal detail</issueDetail>
        <requestresponse>
            <request base64="true">R0VUIC9mdHAvbGVnYWwubWQ/ZmlsZT0uLiUyRi4uJTJGd2luZC5pbmkgSFRUUC8xLjENCkhvc3Q6IGxvY2FsaG9zdDozMDAwDQoNCg==</request>
            <response base64="true">SFRUUC8xLjEgMjAwIE9LDQoNCg==</response>
        </requestresponse>
    </issue>
</issues>
"""

def test_burp_xml_parsing_all_four_findings():
    parser = BurpParser()
    findings = parser.parse(SAMPLE_BURP_2024_XML)

    assert len(findings) == 4

    # Finding 1: Reflected XSS
    f1 = findings[0]
    assert f1["scanner"] == "Burp Suite"
    assert f1["title"] == "Reflected Cross-Site Scripting"
    assert f1["url"] == "http://localhost:3000/rest/products/search?q=test"
    assert f1["method"] == "GET"
    assert f1["parameter"] == "q"
    assert f1["headers"].get("Host") == "localhost:3000"

    # Finding 2: SQL Injection
    f2 = findings[1]
    assert f2["scanner"] == "Burp Suite"
    assert f2["title"] == "SQL Injection"
    assert f2["url"] == "http://localhost:3000/rest/user/login"
    assert f2["method"] == "POST"
    assert f2["parameter"] == "email"
    assert "admin@juice-sh.op" in f2["body"]
    assert f2["headers"].get("Content-Type") == "application/json"

    # Finding 3: Cross-Site Request Forgery
    f3 = findings[2]
    assert f3["scanner"] == "Burp Suite"
    assert f3["title"] == "Cross-Site Request Forgery"
    assert f3["url"] == "http://localhost:3000/profile/image/file"
    assert f3["method"] == "POST"
    assert f3["parameter"] == "url"
    assert f3["cookies"].get("session") == "sess_123"
    assert "url=http" in f3["body"]

    # Finding 4: File Path Traversal
    f4 = findings[3]
    assert f4["scanner"] == "Burp Suite"
    assert f4["title"] == "File Path Traversal"
    assert f4["url"] == "http://localhost:3000/ftp/legal.md?file=..%2F..%2Fwind.ini"
    assert f4["method"] == "GET"
    assert f4["parameter"] == "file"

def test_burp_xml_normalization_and_verification_requests():
    parser = BurpParser()
    raw_findings = parser.parse(SAMPLE_BURP_2024_XML)

    # Finding 1 Normalization
    model1 = Normalizer.normalize_finding(raw_findings[0], 1)
    req1 = Normalizer.create_verification_request(model1)
    assert model1.vulnerability_type == "XSS"
    assert req1.target_url == "http://localhost:3000/rest/products/search?q=test"
    assert req1.http_method == "GET"
    assert req1.query_parameters.get("q") == "test"
    assert req1.verification_metadata.get("parameter") == "q"

    # Finding 2 Normalization
    model2 = Normalizer.normalize_finding(raw_findings[1], 2)
    req2 = Normalizer.create_verification_request(model2)
    assert model2.vulnerability_type == "SQL_INJECTION"
    assert req2.target_url == "http://localhost:3000/rest/user/login"
    assert req2.http_method == "POST"
    assert req2.body_parameters.get("email") == "admin@juice-sh.op"
    assert req2.verification_metadata.get("parameter") == "email"

    # Finding 3 Normalization
    model3 = Normalizer.normalize_finding(raw_findings[2], 3)
    req3 = Normalizer.create_verification_request(model3)
    assert model3.vulnerability_type == "CSRF"
    assert req3.target_url == "http://localhost:3000/profile/image/file"
    assert req3.http_method == "POST"
    assert req3.cookies.get("session") == "sess_123"
    assert req3.body_parameters.get("url") == "http://example.com"

    # Finding 4 Normalization
    model4 = Normalizer.normalize_finding(raw_findings[3], 4)
    req4 = Normalizer.create_verification_request(model4)
    assert model4.vulnerability_type == "UNKNOWN"
    assert req4.target_url == "http://localhost:3000/ftp/legal.md?file=..%2F..%2Fwind.ini"
    assert req4.http_method == "GET"
    assert req4.verification_metadata.get("parameter") == "file"


def test_burp_xml_preamble_parsing():
    preamble_xml = """This XML file does not appear to have any style information associated with it. The document tree is shown below.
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
</issues>"""

    parser = BurpParser()
    findings = parser.parse(preamble_xml)
    assert len(findings) == 1
    assert findings[0]["title"] == "Cross-site scripting (reflected)"
    assert findings[0]["parameter"] == "q"
    assert findings[0]["url"] == "http://localhost:3000/rest/products/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

