import json
from app.ingestion.zap_parser import ZapParser
from app.ingestion.burp_parser import BurpParser

def test_zap_parser_handles_alerts():
    zap_data = {
        "site": [
            {
                "@name": "http://localhost:3000",
                "alerts": [
                    {
                        "alert": "Cross Site Scripting (Reflected)",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://localhost:3000/product?id=1",
                                "method": "GET",
                                "param": "id",
                                "evidence": "alert(1)",
                                "header": "GET /product?id=1 HTTP/1.1\nCookie: foo=bar"
                            }
                        ]
                    }
                ]
            }
        ]
    }
    
    parser = ZapParser()
    findings = parser.parse(json.dumps(zap_data))
    
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scanner"] == "ZAP"
    assert finding["title"] == "Cross Site Scripting (Reflected)"
    assert finding["severity"] == "High"
    assert finding["url"] == "http://localhost:3000/product?id=1"
    assert finding["parameter"] == "id"
    assert finding["cookies"]["foo"] == "bar"

def test_zap_parser_xml():
    zap_xml = """<?xml version="1.0" encoding="UTF-8"?>
<OWASPZAPReport version="2.14.0">
    <site name="http://localhost:3000" host="localhost" port="3000" ssl="false">
        <alerts>
            <alertitem>
                <alert>SQL Injection</alert>
                <riskdesc>High (Medium)</riskdesc>
                <confidence>Medium</confidence>
                <desc>SQL Injection description</desc>
                <instances>
                    <instance>
                        <uri>http://localhost:3000/products</uri>
                        <method>GET</method>
                        <param>id</param>
                        <evidence>SQLite error</evidence>
                        <header>GET /products?id=1 HTTP/1.1\nCookie: sid=abc</header>
                    </instance>
                </instances>
            </alertitem>
        </alerts>
    </site>
</OWASPZAPReport>"""
    
    parser = ZapParser()
    findings = parser.parse(zap_xml)
    
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scanner"] == "ZAP"
    assert finding["title"] == "SQL Injection"
    assert finding["severity"] == "High"
    assert finding["url"] == "http://localhost:3000/products"
    assert finding["parameter"] == "id"
    assert finding["cookies"]["sid"] == "abc"
    assert finding["evidence"] == "SQLite error"

def test_burp_parser_handles_issues():
    burp_data = {
        "issues": [
            {
                "name": "SQL injection",
                "severity": "High",
                "confidence": "Certain",
                "host": "localhost",
                "port": "3000",
                "protocol": "http",
                "path": "/products",
                "parameter": "id",
                "requestresponse": [
                    {
                        "request": "R0VUIC9wcm9kdWN0cz9pZD0xMCBIVFRQLzEuMQ0KSG9zdDogbG9jYWxob3N0OjMwMDANCkNvb2tpZTogc2Vzc2lvbj1hYmMxMjMNCg0K" # Base64 encoded request
                    }
                ]
            }
        ]
    }
    
    parser = BurpParser()
    findings = parser.parse(json.dumps(burp_data))
    
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scanner"] == "Burp Suite"
    assert finding["title"] == "SQL injection"
    assert finding["severity"] == "High"
    assert finding["method"] == "GET"
    assert finding["cookies"]["session"] == "abc123"

def test_burp_parser_xml():
    burp_xml = """<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<issues burpVersion="2023.1.2">
    <issue>
        <serialNumber>12345</serialNumber>
        <name>Cross-site scripting</name>
        <host ip="127.0.0.1">localhost</host>
        <path>/products</path>
        <severity>High</severity>
        <confidence>Certain</confidence>
        <issueBackground>Background info</issueBackground>
        <issueDetail>Detail info</issueDetail>
        <parameter>name</parameter>
        <requestresponse>
            <request method="GET" encoding="base64">R0VUIC9wcm9kdWN0cz9uYW1lPXRlc3QgSFRUUC8xLjENCkNvb2tpZTogc2lkPXh5eg0KDg0K</request>
        </requestresponse>
    </issue>
</issues>"""

    parser = BurpParser()
    findings = parser.parse(burp_xml)
    
    assert len(findings) == 1
    finding = findings[0]
    assert finding["scanner"] == "Burp Suite"
    assert finding["title"] == "Cross-site scripting"
    assert finding["severity"] == "High"
    assert finding["method"] == "GET"
    assert finding["cookies"]["sid"] == "xyz"
    assert finding["evidence"] == "Background info Detail info"

def test_zap_xml_consistent_representation():
    zap_xml = """<?xml version="1.0" encoding="UTF-8"?>
<OWASPZAPReport version="2.14.0">
    <site name="http://localhost:5000" host="127.0.0.1" port="5000" ssl="false">
        <alerts>
            <alertitem>
                <pluginid>40018</pluginid>
                <alert>SQL Injection</alert>
                <name>SQL Injection</name>
                <riskcode>3</riskcode>
                <riskdesc>High (Medium)</riskdesc>
                <confidence>Medium</confidence>
                <cweid>89</cweid>
                <wascid>19</wascid>
                <desc>SQL Injection description</desc>
                <instances>
                    <instance>
                        <uri>http://localhost:5000/products?id=1</uri>
                        <method>GET</method>
                        <param>id</param>
                        <attack>1' AND 1=1 --</attack>
                        <evidence>SQLite error</evidence>
                        <header>GET /products?id=1 HTTP/1.1</header>
                    </instance>
                </instances>
            </alertitem>
            <alertitem>
                <pluginid>10021</pluginid>
                <alert>XSS Without CWE</alert>
                <name>XSS Without CWE</name>
                <riskdesc>Medium (Low)</riskdesc>
                <confidence>Low</confidence>
                <desc>XSS description</desc>
                <instances>
                    <instance>
                        <uri>http://localhost:5000/search?q=test</uri>
                        <method>GET</method>
                        <param>q</param>
                        <evidence>alert(1)</evidence>
                    </instance>
                </instances>
            </alertitem>
        </alerts>
    </site>
</OWASPZAPReport>"""

    parser = ZapParser()
    findings = parser.parse(zap_xml)
    
    assert len(findings) == 2
    
    # 1. First finding assertions (SQL Injection)
    f1 = findings[0]
    assert f1["scanner"] == "ZAP"
    assert f1["title"] == "SQL Injection"
    assert f1["severity"] == "High"
    assert f1["confidence"] == "Medium"
    assert f1["url"] == "http://localhost:5000/products?id=1"
    assert f1["method"] == "GET"
    assert f1["parameter"] == "id"
    assert f1["evidence"] == "SQLite error"
    
    # Raw finding metadata check
    raw_f1 = f1["raw_finding"]
    assert isinstance(raw_f1, dict)
    assert raw_f1["alert"]["pluginid"] == "40018"
    assert raw_f1["alert"]["cweid"] == "89"
    assert raw_f1["alert"]["wascid"] == "19"
    assert raw_f1["alert"]["desc"] == "SQL Injection description"
    assert raw_f1["instance"]["attack"] == "1' AND 1=1 --"
    assert raw_f1["instance"]["evidence"] == "SQLite error"
    
    # 2. Second finding assertions (XSS without CWE ID)
    f2 = findings[1]
    assert f2["title"] == "XSS Without CWE"
    raw_f2 = f2["raw_finding"]
    assert raw_f2["alert"]["cweid"] is None
    assert raw_f2["alert"]["pluginid"] == "10021"

def test_normalizer_defensive_alert_string_and_dict():
    from app.normalization.normalizer import Normalizer
    
    # Test case 1: alert is represented as a dictionary containing cweid
    raw_dict = {
        "title": "Some vulnerability",
        "scanner": "ZAP",
        "raw_finding": {
            "alert": {
                "alert": "Some alert",
                "cweid": "89"
            }
        }
    }
    f1 = Normalizer.normalize_finding(raw_dict, 1)
    assert f1.vulnerability_type == "SQL_INJECTION"
    
    # Test case 2: alert is represented as a string (crash scenario)
    raw_str = {
        "title": "Some vulnerability",
        "scanner": "ZAP",
        "raw_finding": {
            "alert": "SQL Injection",
            "cweid": "79"
        }
    }
    f2 = Normalizer.normalize_finding(raw_str, 2)
    assert f2.vulnerability_type == "XSS"
    
    # Test case 3: alert is a string, and cweid is absent (should fallback to title matching)
    raw_str_no_cwe = {
        "title": "CSRF vulnerability",
        "scanner": "ZAP",
        "raw_finding": {
            "alert": "Cross-Site Request Forgery",
        }
    }
    f3 = Normalizer.normalize_finding(raw_str_no_cwe, 3)
    assert f3.vulnerability_type == "CSRF"

def test_zap_parser_and_normalizer_post_json_replay():
    from app.normalization.normalizer import Normalizer
    
    # 1. POST JSON finding representation (e.g. Juice Shop login)
    zap_data = {
        "site": [
            {
                "@name": "http://127.0.0.1:3000",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:3000/rest/user/login",
                                "method": "POST",
                                "param": "email",
                                "evidence": "error in SQL syntax",
                                "header": "POST /rest/user/login HTTP/1.1\nContent-Type: application/json\nHost: 127.0.0.1:3000",
                                "body": '{"email": "admin@juice-sh.op", "password": "password123"}'
                            }
                        ]
                    }
                ]
            }
        ]
    }
    
    parser = ZapParser()
    findings = parser.parse(json.dumps(zap_data))
    assert len(findings) == 1
    f = findings[0]
    
    assert f["method"] == "POST"
    assert f["body"] == '{"email": "admin@juice-sh.op", "password": "password123"}'
    assert f["headers"]["Content-Type"] == "application/json"
    
    # 2. Normalize and check Verification Request Model creation
    finding_obj = Normalizer.normalize_finding(f, 1)
    req = Normalizer.create_verification_request(finding_obj)
    
    assert req.http_method == "POST"
    assert req.body_parameters == {"email": "admin@juice-sh.op", "password": "password123"}
    assert req.headers["Content-Type"] == "application/json"
    assert req.verification_metadata["parameter"] == "email"
    
    # Check that HTTP Context/original_request string contains actual method and body
    assert "POST /rest/user/login" in req.original_request
    assert '{"email": "admin@juice-sh.op", "password": "password123"}' in req.original_request
    
    # 3. GET finding remains GET
    zap_get_data = {
        "site": [
            {
                "@name": "http://127.0.0.1:3000",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:3000/products?id=1",
                                "method": "GET",
                                "param": "id",
                                "evidence": "error in SQL syntax",
                                "header": "GET /products?id=1 HTTP/1.1\nHost: 127.0.0.1:3000"
                            }
                        ]
                    }
                ]
            }
        ]
    }
    findings_get = parser.parse(json.dumps(zap_get_data))
    finding_get_obj = Normalizer.normalize_finding(findings_get[0], 2)
    req_get = Normalizer.create_verification_request(finding_get_obj)
    assert req_get.http_method == "GET"

def test_flat_json_finding_ingestion():
    flat_json = {
        "title": "SQL Injection",
        "scanner": "OWASP ZAP",
        "vulnerability_type": "SQL_INJECTION",
        "severity": "High",
        "confidence": "High",
        "url": "http://127.0.0.1:3000/rest/user/login",
        "method": "POST",
        "parameter": "email",
        "evidence": "Potential SQL injection in login email parameter",
        "body": '{"email": "test@test.com"}'
    }
    
    parser = ZapParser()
    findings = parser.parse(json.dumps(flat_json))
    assert len(findings) == 1
    f = findings[0]
    assert f["title"] == "SQL Injection"
    assert f["url"] == "http://127.0.0.1:3000/rest/user/login"
    assert f["method"] == "POST"
    assert f["parameter"] == "email"
    assert f["body"] == '{"email": "test@test.com"}'

def test_finding_analyzer_json_and_post_preservation():
    from app.ai.finding_analyzer import FindingAnalyzer
    from app.normalization.normalizer import Normalizer
    import json

    sample_dict = {
        "title": "SQL Injection",
        "scanner": "ZAP",
        "url": "http://127.0.0.1:3000/rest/user/login",
        "method": "POST",
        "parameter": "email",
        "body": '{"email": "admin@juice-sh.op", "password": "password123"}'
    }
    sample_json = json.dumps(sample_dict)

    analyzer = FindingAnalyzer()
    parsed = analyzer.analyze_raw_text(sample_json)

    assert parsed["method"] == "POST"
    assert parsed["parameter"] == "email"
    assert parsed["body"] == '{"email": "admin@juice-sh.op", "password": "password123"}'

    # Check normalization and verification request pipeline
    finding_obj = Normalizer.normalize_finding(parsed, 100)
    assert finding_obj.method == "POST"
    assert finding_obj.parameter == "email"
    assert finding_obj.body == '{"email": "admin@juice-sh.op", "password": "password123"}'

    req = Normalizer.create_verification_request(finding_obj)
    assert req.http_method == "POST"
    assert req.verification_metadata["parameter"] == "email"
    assert req.body_parameters == {"email": "admin@juice-sh.op", "password": "password123"}
    assert "POST /rest/user/login" in req.original_request
    assert '{"email": "admin@juice-sh.op", "password": "password123"}' in req.original_request
