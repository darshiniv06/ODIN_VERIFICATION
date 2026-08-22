import pytest
from unittest.mock import patch
from app.harness.scope_policy import ScopePolicy
from app.config import settings

def test_scope_policy_allows_local_targets():
    # Loopback targets should always be allowed for development
    assert ScopePolicy.validate_target("http://localhost:3000/endpoint") is True
    assert ScopePolicy.validate_target("http://127.0.0.1/search") is True
    assert ScopePolicy.validate_target("http://[::1]/settings") is True
    assert ScopePolicy.validate_target("https://localhost:8443/api") is True

def test_scope_policy_allows_explicitly_allowlisted():
    # Patch configurations to test allowlists
    with patch.object(settings, 'TARGET_ALLOWLIST', [
        "staging.example.com",
        "staging.example.com:8443",
        "10.10.10.20",
        "10.10.10.20:8080"
    ]):
        # explicitly allowlisted domain
        assert ScopePolicy.validate_target("https://staging.example.com/login") is True
        
        # explicitly allowlisted domain:port
        assert ScopePolicy.validate_target("http://staging.example.com:8443/search") is True
        
        # explicitly allowlisted private IP
        assert ScopePolicy.validate_target("http://10.10.10.20/endpoint") is True
        
        # explicitly allowlisted private IP:port
        assert ScopePolicy.validate_target("http://10.10.10.20:8080/configs") is True

def test_scope_policy_blocks_unauthorized_targets():
    with patch.object(settings, 'TARGET_ALLOWLIST', ["staging.example.com"]):
        # arbitrary public domain
        assert ScopePolicy.validate_target("http://google.com") is False
        assert ScopePolicy.validate_target("https://github.com/login") is False
        
        # arbitrary public IP
        assert ScopePolicy.validate_target("http://8.8.8.8/") is False
        
        # unauthorized domain
        assert ScopePolicy.validate_target("https://random-example.com/api") is False

def test_scope_policy_private_networks_configuration():
    # When ALLOW_PRIVATE_NETWORKS is False, unlisted private IP targets and domains resolving to them are BLOCKED
    with patch.object(settings, 'TARGET_ALLOWLIST', []), \
         patch.object(settings, 'ALLOW_PRIVATE_NETWORKS', False):
        
        # Unlisted private IP
        assert ScopePolicy.validate_target("http://192.168.1.10/admin") is False
        assert ScopePolicy.validate_target("http://10.0.0.1:8080/") is False
        
        # Host name resolving to a private IP (e.g. random-example.com) should be BLOCKED if unlisted
        with patch('socket.getaddrinfo', return_value=[(None, None, None, None, ('192.168.1.100', None))]):
            assert ScopePolicy.validate_target("https://random-example.com/login") is False

    # When ALLOW_PRIVATE_NETWORKS is True, unlisted private IP targets are ALLOWED
    with patch.object(settings, 'TARGET_ALLOWLIST', []), \
         patch.object(settings, 'ALLOW_PRIVATE_NETWORKS', True):
         
        # Unlisted private IP is allowed in this mode
        assert ScopePolicy.validate_target("http://192.168.1.10/admin") is True
        
        # Domain resolving to private IP is allowed in this mode
        with patch('socket.getaddrinfo', return_value=[(None, None, None, None, ('192.168.1.100', None))]):
            assert ScopePolicy.validate_target("https://random-example.com/login") is True

def test_scope_policy_blocks_malformed_and_unsupported():
    # Malformed URLs
    assert ScopePolicy.validate_target("") is False
    assert ScopePolicy.validate_target(None) is False
    assert ScopePolicy.validate_target("http://") is False
    assert ScopePolicy.validate_target("http://   ") is False
    assert ScopePolicy.validate_target("http://abc@def") is False
    assert ScopePolicy.validate_target("http://abc#def") is False
    
    # Unsupported URL schemes
    assert ScopePolicy.validate_target("ftp://localhost/file.txt") is False
    assert ScopePolicy.validate_target("gopher://127.0.0.1") is False
    assert ScopePolicy.validate_target("javascript:alert(1)") is False
    assert ScopePolicy.validate_target("file:///etc/passwd") is False

def test_http_client_redirect_scope_protection():
    from unittest.mock import MagicMock
    from app.execution.http_client import HttpClient

    target_url = "http://localhost:5000/start"
    
    # Simulate a redirect response pointing to an unauthorized external domain
    mock_res_302 = MagicMock()
    mock_res_302.status_code = 302
    mock_res_302.headers = {"Location": "http://malicious-external-site.com/hijack"}
    mock_res_302.cookies = None
    
    with patch('requests.request', return_value=mock_res_302) as mock_req:
        res = HttpClient.send_request(target_url, allow_redirects=True)
        # The first request (in-scope loopback target) goes through
        mock_req.assert_called_once()
        
        # The redirect URL http://malicious-external-site.com/hijack is out of scope and gets blocked
        assert res["status_code"] is None
        assert "blocked" in res["error"].lower()
