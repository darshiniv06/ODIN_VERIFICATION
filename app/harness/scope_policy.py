import socket
import ipaddress
import logging
from urllib.parse import urlparse
from app.config import settings

logger = logging.getLogger("app.security.scope_policy")

class ScopePolicy:
    @staticmethod
    def is_ip_private_or_loopback(ip_str: str) -> bool:
        """
        Returns True if the IP is private (RFC 1918) or loopback.
        """
        try:
            ip = ipaddress.ip_address(ip_str)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return False

    @staticmethod
    def check_allowlist(host: str, port: int, scheme: str, allowlist: list) -> bool:
        """
        Helper to check if host/port combination is in TARGET_ALLOWLIST.
        """
        host_clean = host.strip().lower()
        
        # 1. Exact host check
        if host_clean in allowlist:
            return True
            
        # 2. Host and port check
        if port is None:
            port = 80 if scheme == "http" else 443 if scheme == "https" else None
            
        if port is not None:
            host_with_port = f"{host_clean}:{port}"
            if host_with_port in allowlist:
                return True
                
        return False

    @classmethod
    def validate_target(cls, url: str) -> bool:
        """
        Validates whether the target URL is within the authorized testing scope.
        Returns True if authorized, False otherwise.
        """
        if not url:
            cls._log_decision(url, False, "URL is empty or None.")
            return False
            
        try:
            parsed = urlparse(url)
            scheme = parsed.scheme.lower() if parsed.scheme else ""
            
            # 1. Scheme Validation
            if scheme not in ("http", "https"):
                cls._log_decision(url, False, f"Unsupported scheme: '{scheme}'. Only HTTP and HTTPS are permitted.")
                return False
                
            host = parsed.hostname
            if not host:
                cls._log_decision(url, False, "Malformed URL: hostname could not be parsed.")
                return False
                
            host_lower = host.strip().lower()
            
            # Prevent simple injection or malformed chars in hostname
            if any(c in host_lower for c in (" ", "\t", "\r", "\n", "@", "#", "/")):
                cls._log_decision(url, False, "Malformed URL: hostname contains forbidden characters.")
                return False

            port = parsed.port
            allowlist = [t.strip().lower() for t in settings.TARGET_ALLOWLIST]

            # 2. Loopback checks (allowed for development by default)
            is_loopback_host = host_lower in ("localhost", "127.0.0.1", "::1")
            
            # 3. Check explicit host allowlist
            is_host_allowlisted = cls.check_allowlist(host_lower, port, scheme, allowlist)

            # 4. DNS Rebinding / Resolved IP Checks
            resolved_ips = []
            try:
                # Perform DNS resolution for both IPv4 and IPv6
                addr_info = socket.getaddrinfo(host_lower, None)
                for item in addr_info:
                    ip_candidate = item[4][0]
                    if ip_candidate not in resolved_ips:
                        resolved_ips.append(ip_candidate)
            except socket.gaierror:
                # If resolution fails and the host was explicitly allowlisted or loopback, we permit it
                # to support offline test environments with dummy domain names.
                if is_host_allowlisted or is_loopback_host:
                    cls._log_decision(url, True, f"DNS resolution failed, but host is authorized (allowlisted={is_host_allowlisted}, loopback={is_loopback_host}).")
                    return True
                
                cls._log_decision(url, False, "DNS resolution failed and the host is not authorized.")
                return False

            # Validate all resolved IPs to prevent DNS rebinding
            for ip_str in resolved_ips:
                try:
                    ip = ipaddress.ip_address(ip_str)
                except ValueError:
                    cls._log_decision(url, False, f"Resolved to an invalid IP address format: {ip_str}")
                    return False

                # Check if this IP itself or IP:port is explicitly allowlisted
                is_ip_allowlisted = cls.check_allowlist(ip_str, port, scheme, allowlist)

                # Authorize if:
                # - IP is loopback
                # - OR host or IP is explicitly allowlisted
                # - OR IP is private and ALLOW_PRIVATE_NETWORKS is True
                if ip.is_loopback:
                    continue
                elif is_host_allowlisted or is_ip_allowlisted:
                    continue
                elif ip.is_private and settings.ALLOW_PRIVATE_NETWORKS:
                    continue
                else:
                    cls._log_decision(
                        url, 
                        False, 
                        f"Resolved IP {ip_str} is unauthorized. "
                        f"allowlisted_host={is_host_allowlisted}, allowlisted_ip={is_ip_allowlisted}, "
                        f"private_net_allowed={settings.ALLOW_PRIVATE_NETWORKS}"
                    )
                    return False

            cls._log_decision(url, True, f"Scope check passed. loopback_host={is_loopback_host}, allowlisted={is_host_allowlisted}")
            return True

        except Exception as e:
            cls._log_decision(url, False, f"Exception occurred during scope validation: {str(e)}")
            return False

    @staticmethod
    def _log_decision(url: str, is_allowed: bool, reason: str):
        if is_allowed:
            logger.info(f"[SCOPE ALLOWED] URL: {url} | Reason: {reason}")
        else:
            logger.warning(f"[SCOPE BLOCKED] URL: {url} | Reason: {reason}")
