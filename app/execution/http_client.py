import requests
import time
from typing import Dict, Any, Optional
from urllib.parse import urljoin
from app.config import settings
from app.harness.scope_policy import ScopePolicy

class HttpClient:
    @staticmethod
    def send_request(
        url: str,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        allow_redirects: bool = True
    ) -> Dict[str, Any]:
        """
        Sends an HTTP request with configured timeout and error handling.
        Manually resolves redirects to check every destination against ScopePolicy.
        """
        headers = headers or {}
        if "User-Agent" not in headers:
            headers["User-Agent"] = "AI-Vuln-Verifier-Controlled-Client/1.0"

        start_time = time.time()
        current_url = url
        redirects_followed = 0
        max_redirects = 5
        current_cookies = dict(cookies) if cookies else {}
        current_method = method.upper()

        try:
            while True:
                # 1. Enforce scope check on the destination URL before requesting it
                if not ScopePolicy.validate_target(current_url):
                    return {
                        "status_code": None,
                        "headers": {},
                        "cookies": {},
                        "body": "",
                        "execution_time": time.time() - start_time,
                        "error": f"Request blocked: Destination URL is outside the authorized testing scope: {current_url}"
                    }

                # Send request with allow_redirects=False to intercept redirect responses
                response = requests.request(
                    method=current_method,
                    url=current_url,
                    headers=headers,
                    cookies=current_cookies,
                    params=params,
                    data=data,
                    timeout=settings.TIMEOUT_SECONDS,
                    allow_redirects=False
                )

                # Merge any set cookies for subsequent redirects
                if response.cookies:
                    current_cookies.update(dict(response.cookies))

                # Check for HTTP redirect status codes
                if allow_redirects and response.status_code in (301, 302, 303, 307, 308):
                    location = response.headers.get("Location")
                    if location:
                        # Construct absolute URL for next hop
                        current_url = urljoin(current_url, location)
                        redirects_followed += 1
                        
                        if redirects_followed > max_redirects:
                            return {
                                "status_code": response.status_code,
                                "headers": dict(response.headers),
                                "cookies": dict(response.cookies),
                                "body": "Too many redirects",
                                "execution_time": time.time() - start_time,
                                "error": "Maximum redirect limit exceeded."
                            }
                        
                        # Convert method to GET for 301, 302, and 303 redirects as per standard client specs
                        if response.status_code in (301, 302, 303):
                            current_method = "GET"
                            # Clear body payload for redirects
                            data = None
                            params = None
                        continue

                # Final response reached or redirect following is disabled
                execution_time = time.time() - start_time
                return {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),
                    "cookies": dict(response.cookies),
                    "body": response.text,
                    "execution_time": execution_time,
                    "error": None
                }

        except requests.exceptions.Timeout:
            execution_time = time.time() - start_time
            return {
                "status_code": None,
                "headers": {},
                "cookies": {},
                "body": "",
                "execution_time": execution_time,
                "error": "Timeout occurred during verification request."
            }
        except requests.exceptions.RequestException as e:
            execution_time = time.time() - start_time
            return {
                "status_code": None,
                "headers": {},
                "cookies": {},
                "body": "",
                "execution_time": execution_time,
                "error": f"Request failed: {str(e)}"
            }
