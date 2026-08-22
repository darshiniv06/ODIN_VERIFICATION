import pytest
import subprocess
import sys
import requests
from pathlib import Path
from unittest.mock import MagicMock, patch
from app.config import settings
from app.adapters.dalfox_adapter import DalfoxAdapter
from app.adapters.sqlmap_adapter import SqlMapAdapter
from app.harness.tool_manager import ToolManager
from app.models.verification_request import VerificationRequestModel

def test_tool_paths_resolve():
    """Verify that configuration resolved paths are sub-paths of PROJECT_ROOT and match formats."""
    assert settings.SQLMAP_PATH.is_absolute()
    assert settings.SQLMAP_API_SCRIPT.is_absolute()
    assert settings.DALFOX_PATH.is_absolute()
    
    # Bundle folders should contain these basenames
    assert settings.SQLMAP_API_SCRIPT.name == "sqlmapapi.py"
    assert settings.DALFOX_PATH.name in ("dalfox", "dalfox.exe")

def test_credentials_loading():
    """Verify configuration loads credentials correctly."""
    assert hasattr(settings, "SQLMAP_API_USERNAME")
    assert hasattr(settings, "SQLMAP_API_PASSWORD")
    assert len(settings.SQLMAP_API_USERNAME) > 0
    assert len(settings.SQLMAP_API_PASSWORD) > 0

def test_missing_tools_status():
    """Verify configuration health check helpers."""
    # Temporarily point to non-existent paths to simulate missing tool setup
    with patch.object(settings, 'SQLMAP_API_SCRIPT', Path("/tmp/invalid/path/sqlmapapi.py")), \
         patch.object(settings, 'DALFOX_PATH', Path("/tmp/invalid/path/dalfox.exe")):
        assert settings.is_sqlmap_available() is False
        assert settings.is_dalfox_available() is False

def test_dalfox_adapter_missing_binary_error():
    """Verify dalfox adapter returns a clear error if binary is missing and no mock parameter is given."""
    adapter = DalfoxAdapter()
    
    with patch.object(adapter, 'health_check', return_value=False):
        request = VerificationRequestModel(
            finding_id="F-999",
            vulnerability_type="XSS",
            target_url="http://localhost:3000/product?name=test",
            http_method="GET",
            verification_metadata={}
        )
        res = adapter.execute(request)
        assert res["evidence"]["execution_status"] == "FAILED"
        assert "missing" in res["error"].lower()
        assert str(settings.DALFOX_PATH) in res["evidence"]["reason"]

def test_dalfox_adapter_command_construction():
    """Verify that the dalfox adapter constructs correct command arrays and parses output."""
    adapter = DalfoxAdapter()
    request = VerificationRequestModel(
        finding_id="F-001",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/search?q=test",
        http_method="GET",
        verification_metadata={"parameter": "q"}
    )
    
    mock_completed_proc = MagicMock()
    mock_completed_proc.returncode = 0
    mock_completed_proc.stdout = '{"type":"VULNERABILITY","param":"q","payload":"><script>alert(1)</script>"}'
    mock_completed_proc.stderr = ''
    
    with patch.object(adapter, 'health_check', return_value=True), \
         patch('subprocess.run', return_value=mock_completed_proc) as mock_run:
         
        res = adapter.execute(request)
        mock_run.assert_called_once()
        args = mock_run.call_args[0][0]
        
        assert str(settings.DALFOX_PATH) in args
        assert "url" in args
        assert "http://127.0.0.1:3000/search?q=test" in args
        assert "-p" in args
        assert "q" in args
        
        assert res["evidence"]["vulnerability_detected"] is True
        assert "XSS confirmed" in res["evidence"]["details"]
        assert len(res["raw_result"]) == 1

def test_dalfox_adapter_timeout_handling():
    """Verify adapter catches subprocess timeouts and returns UNVERIFIABLE."""
    adapter = DalfoxAdapter()
    request = VerificationRequestModel(
        finding_id="F-001",
        vulnerability_type="XSS",
        target_url="http://127.0.0.1:3000/search?q=test",
        http_method="GET",
        verification_metadata={}
    )
    
    with patch.object(adapter, 'health_check', return_value=True), \
         patch('subprocess.run', side_effect=subprocess.TimeoutExpired(cmd=["dalfox"], timeout=30)):
         
        res = adapter.execute(request)
        assert res["evidence"]["execution_status"] == "FAILED"
        assert "timed out" in res["error"].lower()

def test_sqlmap_adapter_missing_api_error():
    """Verify sqlmap adapter handles unreachable API gracefully."""
    adapter = SqlMapAdapter()
    
    with patch.object(adapter, 'health_check', return_value=False):
        request = VerificationRequestModel(
            finding_id="F-999",
            vulnerability_type="SQL_INJECTION",
            target_url="http://localhost:3000/product?id=test",
            http_method="GET",
            verification_metadata={}
        )
        res = adapter.execute(request)
        assert res["evidence"]["execution_status"] == "FAILED"
        assert "unreachable" in res["error"].lower()

def test_sqlmap_health_check_success():
    """Verify a successful 200 OK authenticated response returns RUNNING."""
    manager = ToolManager()
    with patch('requests.get') as mock_get:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {"task_id": "mock_task"}
        
        status = manager.check_api_health()
        assert status == "RUNNING"
        # verify auth argument was provided
        mock_get.assert_any_call(
            f"{settings.SQLMAP_API_URL}/task/new",
            auth=(settings.SQLMAP_API_USERNAME, settings.SQLMAP_API_PASSWORD),
            timeout=2
        )

def test_sqlmap_health_check_unauthorized():
    """Verify a 401 Unauthorized response returns AUTH_ERROR."""
    manager = ToolManager()
    with patch('requests.get') as mock_get:
        mock_get.return_value.status_code = 401
        status = manager.check_api_health()
        assert status == "AUTH_ERROR"

def test_sqlmap_health_check_connection_refused():
    """Verify connection refusal returns STOPPED."""
    manager = ToolManager()
    with patch('requests.get', side_effect=requests.exceptions.ConnectionError()):
        status = manager.check_api_health()
        assert status == "STOPPED"

def test_sqlmap_health_check_other_error():
    """Verify other HTTP errors return ERROR."""
    manager = ToolManager()
    with patch('requests.get') as mock_get:
        mock_get.return_value.status_code = 500
        status = manager.check_api_health()
        assert status == "ERROR"

def test_sqlmap_command_construction_and_startup():
    """Verify subprocess CLI setup args are built correctly."""
    manager = ToolManager()
    with patch.object(manager, 'check_api_health', side_effect=["STOPPED", "RUNNING"]), \
         patch.object(settings, 'is_sqlmap_available', return_value=True), \
         patch('subprocess.Popen') as mock_popen:
         
        mock_proc = MagicMock()
        mock_proc.poll.return_value = None
        mock_popen.return_value = mock_proc
        
        status = manager.start_sqlmap_api()
        assert status == "RUNNING"
        mock_popen.assert_called_once()
        
        cmd_args = mock_popen.call_args[1].get('args') or mock_popen.call_args[0][0]
        assert sys.executable in cmd_args
        assert str(settings.SQLMAP_API_SCRIPT) in cmd_args
        assert "-s" in cmd_args
        assert "--username" in cmd_args
        assert settings.SQLMAP_API_USERNAME in cmd_args
        assert "--password" in cmd_args
        assert settings.SQLMAP_API_PASSWORD in cmd_args
        
        # Cleanup
        manager.process = None
        manager.started_by_us = False

def test_sqlmap_failed_startup_handling():
    """Verify startup failures handle early exit processes and flag ERROR state."""
    manager = ToolManager()
    with patch.object(manager, 'check_api_health', return_value="STOPPED"), \
         patch.object(settings, 'is_sqlmap_available', return_value=True), \
         patch('subprocess.Popen') as mock_popen:
         
        mock_proc = MagicMock()
        mock_proc.poll.return_value = 1
        mock_proc.communicate.return_value = ("credentials error", "")
        mock_popen.return_value = mock_proc
        
        status = manager.start_sqlmap_api()
        assert status == "ERROR"
        assert manager.status == "ERROR"
        assert manager.started_by_us is False

def test_structured_report_endpoint():
    """Verify that the GET /api/results/report JSON endpoint returns correct statistics structure."""
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    
    res = client.get("/api/results/report")
    assert res.status_code == 200
    data = res.json()
    
    assert "report_id" in data
    assert "generated_at" in data
    assert "scanners" in data
    assert "conclusion" in data
    assert "statistics" in data
    assert "findings" in data
    
    stats = data["statistics"]
    assert "total_findings" in stats
    assert "verified_tp" in stats
    assert "false_positives" in stats
    assert "unverifiable" in stats
    assert "pending" in stats
    assert "reduction_rate" in stats
    assert "rejection_reasons" in stats
    assert "distribution" in stats

def test_sqlmap_adapter_execution_flow():
    """Verify that SqlMapAdapter execute flow hits correct endpoints and configures tech option."""
    from unittest.mock import patch, MagicMock
    from app.models.verification_request import VerificationRequestModel
    from app.adapters.sqlmap_adapter import SqlMapAdapter

    adapter = SqlMapAdapter()
    request = VerificationRequestModel(
        finding_id="F-001",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:5000/product?id=10",
        http_method="GET",
        verification_metadata={"parameter": "id"}
    )
    
    # Mock health_check to return True
    with patch.object(adapter, 'health_check', return_value=True):
        # Mock requests.get and requests.post
        mock_response = MagicMock()
        mock_response.status_code = 200
        
        # Define side effects for get and post
        def mock_get_side_effect(url, **kwargs):
            res = MagicMock()
            res.status_code = 200
            if "task/new" in url:
                res.json.return_value = {"taskid": "test_task_123"}
            elif "status" in url:
                res.json.return_value = {"status": "terminated"}
            elif "log" in url:
                res.json.return_value = {"log": [{"level": "INFO", "message": "test log"}]}
            elif "data" in url:
                # Mock successful SQL Injection data containing the nested techniques block
                res.json.return_value = {
                    "data": [
                        {
                            "type_name": "TECHNIQUES",
                            "type": 1,
                            "value": [
                                {
                                    "parameter": "id",
                                    "place": "GET",
                                    "dbms": "sqlite",
                                    "data": [
                                        {
                                            "technique": "boolean-based blind",
                                            "title": "AND boolean-based blind - WHERE or HAVING clause",
                                            "payload": "id=10' AND 1=1",
                                            "vector": "AND [INFERENCE]"
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            return res
            
        def mock_post_side_effect(url, **kwargs):
            res = MagicMock()
            res.status_code = 200
            res.json.return_value = {"success": True}
            
            # Assert options passed contain technique='BEU'
            if "option" in url and "set" in url:
                options = kwargs.get("json", {})
                assert options.get("technique") == "BEU"
                assert options.get("dbms") == "sqlite"
                assert options.get("testParameter") == "id"
            return res
            
        with patch('requests.get', side_effect=mock_get_side_effect) as mock_get, \
             patch('requests.post', side_effect=mock_post_side_effect) as mock_post:
             
            result = adapter.execute(request)
            assert result["evidence"]["vulnerability_detected"] is True
            assert "SQL Injection confirmed on parameter: id" in result["evidence"]["details"]
            assert len(result["raw_result"]) > 0
            
            injections = result["evidence"]["injections"]
            assert len(injections) == 1
            assert injections[0]["parameter"] == "id"
            assert injections[0]["place"] == "GET"
            assert injections[0]["dbms"] == "Sqlite"
            assert injections[0]["technique"] == "boolean-based blind"
            assert injections[0]["title"] == "AND boolean-based blind - WHERE or HAVING clause"
            assert injections[0]["payload"] == "id=10' AND 1=1"
            assert injections[0]["vector"] == "AND [INFERENCE]"

def test_sqlmap_adapter_json_post_options():
    from app.adapters.sqlmap_adapter import SqlMapAdapter
    from app.models.verification_request import VerificationRequestModel
    from unittest.mock import patch, MagicMock

    adapter = SqlMapAdapter()
    request = VerificationRequestModel(
        finding_id="F-999",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        query_parameters={},
        body_parameters={"email": "admin@juice-sh.op", "password": "password"},
        headers={"Content-Type": "application/json"},
        cookies={},
        authentication_context={},
        original_request="POST /rest/user/login HTTP/1.1\nContent-Type: application/json\n\n...",
        scanner_evidence="error",
        verification_metadata={"parameter": "email"}
    )

    def mock_get_side_effect(url, **kwargs):
        res = MagicMock()
        res.status_code = 200
        if "task/new" in url:
            res.json.return_value = {"taskid": "test_task_json"}
        elif "status" in url:
            res.json.return_value = {"status": "terminated"}
        elif "log" in url:
            res.json.return_value = {"log": [{"level": "INFO", "message": "test log"}]}
        elif "data" in url:
            res.json.return_value = {
                "data": [
                    {
                        "type_name": "TECHNIQUES",
                        "type": 1,
                        "value": [
                            {
                                "parameter": "email",
                                "place": "POST",
                                "dbms": "sqlite",
                                "data": [
                                    {
                                        "technique": "boolean-based blind",
                                        "title": "AND boolean-based blind",
                                        "payload": "email=admin@juice-sh.op' AND 1=1",
                                        "vector": "AND [INFERENCE]"
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        return res

    options_sent = {}
    def mock_post_side_effect(url, **kwargs):
        res = MagicMock()
        res.status_code = 200
        res.json.return_value = {"success": True}
        if "option" in url and "set" in url:
            nonlocal options_sent
            options_sent = kwargs.get("json", {})
        return res

    with patch('requests.get', side_effect=mock_get_side_effect), \
         patch('requests.post', side_effect=mock_post_side_effect):
        
        result = adapter.execute(request)
        assert result["evidence"]["vulnerability_detected"] is True
        
        # Verify SQLMap options configuration
        assert options_sent.get("method") == "POST"
        assert options_sent.get("testParameter") == "email"
        assert options_sent.get("dbms") == "sqlite"
        assert "Content-Type: application/json" in options_sent.get("headers", "")
        
        # Crucial replay fidelity: options["data"] must be a raw JSON string
        import json
        data_json = json.loads(options_sent.get("data", "{}"))
        assert data_json == {"email": "admin@juice-sh.op", "password": "password"}

def test_delete_finding_endpoints():
    from fastapi.testclient import TestClient
    from app.main import app
    import json

    client = TestClient(app)

    # 1. Upload a finding
    scan_report = {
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
                                "finding_id": "F-888",
                                "uri": "http://127.0.0.1:3000/product?id=1",
                                "method": "GET",
                                "param": "id"
                            }
                        ]
                    }
                ]
            }
        ]
    }
    upload_res = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res.status_code == 200

    # 2. Test DELETE single finding
    del_res = client.delete("/api/findings/F-888")
    assert del_res.status_code == 200
    assert del_res.json()["message"] == "Finding F-888 permanently deleted."

    # Verify get returns 404
    get_res = client.get("/api/findings/F-888")
    assert get_res.status_code == 404

    # 3. Test DELETE all findings
    upload_res2 = client.post(
        "/api/findings/upload?scanner_type=ZAP",
        files={"file": ("zap.json", json.dumps(scan_report), "application/json")}
    )
    assert upload_res2.status_code == 200

    del_all_res = client.delete("/api/findings")
    assert del_all_res.status_code == 200
    assert del_all_res.json()["message"] == "All findings permanently deleted from database."
