import json
import time
import requests
from app.harness.tool_manager import ToolManager
from app.adapters.sqlmap_adapter import SqlMapAdapter
from app.models.verification_request import VerificationRequestModel
from app.config import settings

def run_diagnostic():
    print("=== STEP 1: Check / Start SQLMap API via ToolManager ===")
    tm = ToolManager()
    status = tm.start_sqlmap_api()
    print("ToolManager start_sqlmap_api status:", status)
    
    health = tm.check_api_health()
    print("API Health Check:", health)

    api_url = settings.SQLMAP_API_URL
    auth = (settings.SQLMAP_API_USERNAME, settings.SQLMAP_API_PASSWORD)

    res = requests.get(f"{api_url}/task/new", auth=auth, timeout=5)
    print("GET /task/new response:", res.status_code, res.text)
    task_id = res.json().get("taskid") or res.json().get("task_id")
    print("Created test task ID:", task_id)
    
    opt_res = requests.get(f"{api_url}/option/{task_id}/get", auth=auth, timeout=5)
    print("GET /option/{task_id}/get response:", opt_res.status_code, opt_res.text[:200])

    # 3. Test sending options to sqlmapapi
    options = {
        "url": "http://127.0.0.1:3000/rest/user/login",
        "method": "POST",
        "testParameter": "email",
        "dbms": "sqlite",
        "technique": "BEU",
        "level": 1,
        "risk": 1,
        "ignoreCode": 401,
        "batch": True,
        "headers": "Content-Type: application/json",
        "data": '{"email": "altest", "password": "test"}'
    }
    opt_set_res = requests.post(f"{api_url}/option/{task_id}/set", json=options, auth=auth, timeout=5)
    print("POST /option/{task_id}/set response:", opt_set_res.status_code, opt_set_res.text)

    # Fetch updated options
    opt_list_res = requests.get(f"{api_url}/option/{task_id}/list", auth=auth, timeout=5)
    print("GET /option/{task_id}/list response:", opt_list_res.status_code, opt_list_res.text)

    requests.get(f"{api_url}/task/{task_id}/delete", auth=auth)

    print("\n=== STEP 4: Execute SqlMapAdapter against Juice Shop login ===")
    req = VerificationRequestModel(
        finding_id="F-DIAG-01",
        vulnerability_type="SQL_INJECTION",
        target_url="http://127.0.0.1:3000/rest/user/login",
        http_method="POST",
        headers={"Content-Type": "application/json"},
        body_parameters={"email": "altest", "password": "test"},
        verification_metadata={"parameter": "email"}
    )

    adapter = SqlMapAdapter()
    adapter_result = adapter.execute(req, settings.SQLI_LITE_PROFILE)
    
    print("\n=== STEP 5: SqlMapAdapter Execution Result ===")
    print("Status / Error:", adapter_result.get("error"))
    print("Execution Time:", adapter_result.get("execution_time"))
    
    ev = adapter_result.get("evidence", {})
    print("\n--- Evidence Summary ---")
    print("tool:", ev.get("tool"))
    print("execution_status:", ev.get("execution_status"))
    print("target_reachable:", ev.get("target_reachable"))
    print("raw_output_parsed:", ev.get("raw_output_parsed"))
    print("vulnerability_detected:", ev.get("vulnerability_detected"))
    print("confirmed_injections:", ev.get("confirmed_injections"))
    print("details:", ev.get("details"))
    print("logs:\n", ev.get("logs"))

    from app.classification.rule_engine import RuleEngine
    verdict = RuleEngine.classify_sqli(ev)
    print("\nRuleEngine.classify_sqli verdict:", verdict)

if __name__ == "__main__":
    run_diagnostic()
