import pytest
import time
import threading
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
from fastapi.testclient import TestClient
from app.main import app
from app.models.database import SessionLocal, Base, engine
from app.models.finding import FindingModel
from app.models.verification_result import VerificationResultModel
from sqlalchemy import text

# Spin up a test client for FastAPI
client = TestClient(app)

# Embedded Vulnerable HTTP Server Handler for testing
class VulnerableHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Suppress logging to keep output clean
        return

    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query = urllib.parse.parse_qs(parsed_url.query)
        
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        
        if path == "/search":
            q = query.get("q", [""])[0]
            html = f"<html><body><h1>Search Results</h1><p>You searched for: {q}</p></body></html>"
            self.wfile.write(html.encode("utf-8"))
        elif path == "/product":
            id_val = query.get("id", [""])[0]
            import sqlite3
            conn = sqlite3.connect(":memory:")
            try:
                c = conn.cursor()
                c.execute("CREATE TABLE products (id INTEGER, name TEXT, desc TEXT)")
                c.execute("INSERT INTO products VALUES (10, 'Target Product', 'Vulnerable SQLite Target')")
                conn.commit()
                c.execute(f"SELECT name, desc FROM products WHERE id = '{id_val}'")
                row = c.fetchone()
                if row:
                    html = f"<html><body><h1>Product Details</h1><p>Product: {row[0]}</p><p>{row[1]}</p></body></html>"
                else:
                    html = f"<html><body><h1>Product Details</h1><p>Product not found.</p></body></html>"
            except Exception as e:
                html = f"<html><body><h1>Database Error</h1><p>SQLITE_ERROR: {str(e)}</p></body></html>"
            finally:
                conn.close()
            self.wfile.write(html.encode("utf-8"))
        else:
            self.wfile.write(b"<html><body><h1>Vulnerable Target App</h1><p>Use /search or /product</p></body></html>")

    def do_POST(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>Transfer Complete</h1><p>State changed</p></body></html>")

@pytest.fixture(scope="module")
def vulnerable_server():
    """Starts the vulnerable local server in a background thread."""
    server = HTTPServer(('127.0.0.1', 5000), VulnerableHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    print("[*] Background vulnerable target server started on port 5000.")
    yield server
    server.shutdown()
    print("[*] Background vulnerable target server stopped.")

@pytest.fixture
def clean_db():
    """Wipes and recreates database tables for isolated testing."""
    db = SessionLocal()
    try:
        db.execute(text("DELETE FROM verification_results"))
        db.execute(text("DELETE FROM verification_requests"))
        db.execute(text("DELETE FROM execution_logs"))
        db.execute(text("DELETE FROM findings"))
        db.commit()
    except Exception:
        db.rollback()
        Base.metadata.drop_all(bind=engine)
        Base.metadata.create_all(bind=engine)
    finally:
        db.close()
    yield

def test_end_to_end_upload_and_verify(vulnerable_server, clean_db):
    # 1. Prepare ZAP Scan JSON alerts
    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5000",
                "alerts": [
                    {
                        "alert": "SQL Injection alert",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:5000/product?id=10&mock_sqli=true",
                                "method": "GET",
                                "param": "id",
                                "evidence": "error in SQL syntax"
                            }
                        ]
                    },
                    {
                        "alert": "Reflected Cross Site Scripting",
                        "riskdesc": "High (Medium)",
                        "confidence": "Medium",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:5000/search?q=test&mock_xss=true",
                                "method": "GET",
                                "param": "q",
                                "evidence": "alert"
                            }
                        ]
                    }
                ]
            }
        ]
    }

    # 2. Upload file
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_export.json", json.dumps(scan_report), "application/json")}
    )
    
    assert upload_res.status_code == 200
    upload_data = upload_res.json()
    assert "Successfully ingested 2 findings" in upload_data["message"]
    finding_ids = upload_data["ids"]
    assert len(finding_ids) == 2
    assert "F-001" in finding_ids
    assert "F-002" in finding_ids

    # 3. Verify findings are in the list
    findings_list_res = client.get("/api/findings")
    assert findings_list_res.status_code == 200
    findings = findings_list_res.json()
    assert len(findings) == 2
    assert findings[0]["finding_id"] == "F-001"
    assert findings[0]["vulnerability_type"] == "SQL_INJECTION"
    assert findings[1]["finding_id"] == "F-002"
    assert findings[1]["vulnerability_type"] == "XSS"

    # 4. Verify F-001 SQL Injection
    verify_sqli_res = client.post(f"/api/verification/verify/F-001")
    assert verify_sqli_res.status_code == 200
    sqli_result = verify_sqli_res.json()
    assert sqli_result["status"] == "TRUE_POSITIVE"
    assert sqli_result["tool_used"] == "SQLMap"
    assert "injections" in sqli_result["evidence"]

    # 5. Verify F-002 XSS
    verify_xss_res = client.post(f"/api/verification/verify/F-002")
    assert verify_xss_res.status_code == 200
    xss_result = verify_xss_res.json()
    assert xss_result["status"] == "TRUE_POSITIVE", f"Xss result was: {xss_result}"
    assert xss_result["tool_used"] == "Dalfox"
    assert "findings" in xss_result["evidence"]

    # 6. Verify stats update correctly
    stats_res = client.get("/api/results/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["cards"]["total"] == 2
    assert stats["cards"]["verified"] == 2
    assert stats["cards"]["false_positives"] == 0
    assert stats["cards"]["unverifiable"] == 0
    assert stats["cards"]["pending"] == 0

    # 7. Verify JSON structured report endpoint retrieves the real verified findings & logs
    report_res = client.get("/api/results/report")
    assert report_res.status_code == 200
    report_data = report_res.json()
    
    assert "report_id" in report_data
    assert "generated_at" in report_data
    assert "findings" in report_data
    assert len(report_data["findings"]) == 2
    
    # Verify first finding (SQLi verified via SQLMap)
    f1 = report_data["findings"][0]
    assert f1["finding_id"] == "F-001"
    assert f1["vulnerability_type"] == "SQL_INJECTION"
    assert f1["verification"]["status"] == "TRUE_POSITIVE"
    assert f1["verification"]["tool_used"] == "SQLMap"
    assert "injections" in f1["verification"]["evidence"]
    
    # Verify second finding (XSS verified via Dalfox)
    f2 = report_data["findings"][1]
    assert f2["finding_id"] == "F-002"
    assert f2["vulnerability_type"] == "XSS"
    assert f2["verification"]["status"] == "TRUE_POSITIVE"
    assert f2["verification"]["tool_used"] == "Dalfox"
    assert "findings" in f2["verification"]["evidence"]
    
    # Check that report statistics match
    assert report_data["statistics"]["total_findings"] == 2
    assert report_data["statistics"]["verified_tp"] == 2
    assert report_data["statistics"]["false_positives"] == 0

def test_end_to_end_xml_flow(vulnerable_server, clean_db):
    # 1. XML raw data with consistent mapping
    zap_xml_data = """<?xml version="1.0" encoding="UTF-8"?>
<OWASPZAPReport version="2.14.0">
    <site name="http://127.0.0.1:5000" host="127.0.0.1" port="5000" ssl="false">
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
                        <uri>http://127.0.0.1:5000/product?id=10&amp;mock_sqli=true</uri>
                        <method>GET</method>
                        <param>id</param>
                        <attack>1' AND 1=1 --</attack>
                        <evidence>SQLite error</evidence>
                        <header>GET /product?id=10&amp;mock_sqli=true HTTP/1.1</header>
                    </instance>
                </instances>
            </alertitem>
        </alerts>
    </site>
</OWASPZAPReport>"""

    # 2. Upload file via API
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_findings.xml", zap_xml_data, "application/xml")}
    )
    assert upload_res.status_code == 200
    upload_data = upload_res.json()
    assert "Successfully ingested 1 findings" in upload_data["message"]
    
    # 3. Verify it is persisted in the database & returned by GET /api/findings
    findings_res = client.get("/api/findings")
    assert findings_res.status_code == 200
    findings = findings_res.json()
    assert len(findings) == 1
    
    f = findings[0]
    assert f["finding_id"] == "F-001"
    assert f["vulnerability_type"] == "SQL_INJECTION"
    assert f["title"] == "SQL Injection"
    assert f["severity"] == "High"
    assert f["url"] == "http://127.0.0.1:5000/product?id=10&mock_sqli=true"
    assert f["method"] == "GET"
    assert f["parameter"] == "id"
    assert f["evidence"] == "SQLite error"


def test_results_endpoint_matches_verification_write_path(vulnerable_server, clean_db):
    """
    Regression test for PROJECT_SPEC.md section 10's known bug:
    'GET /api/results/{id} returns 404 for a finding that /api/findings/{id}
    returns 200 for'.

    Correct/expected behavior, locked in here:
      1. Right after ingestion (before verification), GET /api/findings/{id}
         is 200 (the finding exists) while GET /api/results/{id} is 404
         (nothing has been verified yet -- this part is BY DESIGN, not a bug).
      2. After POST /api/verification/verify/{id}, GET /api/results/{id}
         MUST return 200 with a status matching the write path, and
         GET /api/findings/{id} must still be 200 for the same finding_id --
         i.e. both endpoints key off the same finding_id and the verification
         write path actually persists to what /api/results/{id} reads from.
    """
    scan_report = {
        "site": [
            {
                "@name": "http://127.0.0.1:5000",
                "alerts": [
                    {
                        "alert": "SQL Injection",
                        "riskdesc": "High (High)",
                        "confidence": "High",
                        "cweid": "89",
                        "instances": [
                            {
                                "uri": "http://127.0.0.1:5000/product?id=10&mock_sqli=true",
                                "method": "GET",
                                "param": "id",
                                "evidence": "SQLite error",
                            }
                        ],
                    }
                ],
            }
        ]
    }

    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap_findings.json", json.dumps(scan_report), "application/json")},
    )
    assert upload_res.status_code == 200
    finding_id = upload_res.json()["ids"][0]

    # 1. Pending state: finding exists, no result yet.
    find_res = client.get(f"/api/findings/{finding_id}")
    assert find_res.status_code == 200

    pending_result_res = client.get(f"/api/results/{finding_id}")
    assert pending_result_res.status_code == 404

    # 2. Verify it.
    verify_res = client.post(f"/api/verification/verify/{finding_id}")
    assert verify_res.status_code == 200
    written_status = verify_res.json()["status"]

    # 3. Both endpoints must now agree on the same finding_id.
    find_res_after = client.get(f"/api/findings/{finding_id}")
    assert find_res_after.status_code == 200

    result_res = client.get(f"/api/results/{finding_id}")
    assert result_res.status_code == 200, (
        f"/api/results/{finding_id} returned 404 after verification even though "
        f"/api/findings/{finding_id} returns 200 -- this is exactly the bug "
        f"described in PROJECT_SPEC.md section 10."
    )
    assert result_res.json()["status"] == written_status
    assert result_res.json()["finding_id"] == finding_id
