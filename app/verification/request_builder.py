from typing import Dict, Any, Tuple
import copy
from urllib.parse import urlparse, urlunparse, urlencode, parse_qsl
from app.models.verification_request import VerificationRequestModel

class RequestBuilder:
    @staticmethod
    def build_request(
        req: VerificationRequestModel,
        case: Dict[str, Any],
        target_parameter: str = None
    ) -> Tuple[str, str, Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        """
        Applies a VerificationCase modification strategy to a VerificationRequest.
        Returns:
            (url, method, headers, cookies, query_params, body_params)
        """
        # Deep copy parameters to avoid mutating the original database objects
        query_params = copy.deepcopy(req.query_parameters or {})
        body_params = copy.deepcopy(req.body_parameters or {})
        headers = copy.deepcopy(req.headers or {})
        cookies = copy.deepcopy(req.cookies or {})
        method = req.http_method
        
        strategy = case.get("strategy", "append")
        payload = case.get("payload", "")
        location = case.get("applicable_location", "query")

        # Resolve parameter to test
        param_name = target_parameter or req.verification_metadata.get("parameter")
        # If no specific parameter is given, fallback to request parameter
        if not param_name and hasattr(req, "verification_metadata") and isinstance(req.verification_metadata, dict):
            # check metadata
            param_name = req.verification_metadata.get("parameter")
            
        # If still none, try to infer or fallback
        if not param_name:
            # We will use the parameter stored or fall back to the first query/body param
            # Wait, our model does not have parameter directly as a DB column, but Finding did. 
            # Finding.parameter was used to build the original request.
            # Let's inspect query_params or body_params keys
            if query_params:
                param_name = list(query_params.keys())[0]
            elif body_params:
                param_name = list(body_params.keys())[0]

        # Apply strategy based on location
        if strategy == "remove_param":
            # For CSRF token omission
            tokens_to_remove = [t.strip().lower() for t in payload.split(",")]
            keys_to_remove = []
            
            # Check body params
            for k in body_params.keys():
                if k.lower() in tokens_to_remove:
                    keys_to_remove.append(k)
            for k in keys_to_remove:
                body_params.pop(k, None)
                
            # Check query params
            keys_to_remove = []
            for k in query_params.keys():
                if k.lower() in tokens_to_remove:
                    keys_to_remove.append(k)
            for k in keys_to_remove:
                query_params.pop(k, None)

        elif strategy == "remove_headers":
            # For header removal tests (e.g. Origin, Referer)
            headers_to_remove = [h.strip().lower() for h in payload.split(",")]
            keys_to_remove = []
            for k in headers.keys():
                if k.lower() in headers_to_remove:
                    keys_to_remove.append(k)
            for k in keys_to_remove:
                headers.pop(k, None)

        elif strategy == "modify_param":
            # For token replacement
            tokens_to_modify = ["csrf_token", "token", "xsrf_token", "_csrf"]
            modified = False
            for k in body_params.keys():
                if any(tok in k.lower() for tok in tokens_to_modify):
                    body_params[k] = payload
                    modified = True
            for k in query_params.keys():
                if any(tok in k.lower() for tok in tokens_to_modify):
                    query_params[k] = payload
                    modified = True
            
            # If we didn't find specific token key, apply to target parameter
            if not modified and param_name:
                if param_name in body_params:
                    body_params[param_name] = payload
                elif param_name in query_params:
                    query_params[param_name] = payload

        else: # append or replace
            def modify_val(current_val: str) -> str:
                if strategy == "replace":
                    return payload
                return f"{current_val}{payload}"

            if location == "query" and param_name:
                if param_name in query_params:
                    query_params[param_name] = modify_val(query_params[param_name])
                else:
                    query_params[param_name] = payload
            elif location == "body" and param_name:
                if param_name in body_params:
                    body_params[param_name] = modify_val(body_params[param_name])
                else:
                    body_params[param_name] = payload
            elif location == "cookies" and param_name:
                if param_name in cookies:
                    cookies[param_name] = modify_val(cookies[param_name])
                else:
                    cookies[param_name] = payload
            elif location == "headers" and param_name:
                if param_name in headers:
                    headers[param_name] = modify_val(headers[param_name])
                else:
                    headers[param_name] = payload

        # Reconstruct Target URL with query parameters
        parsed_url = urlparse(req.target_url)
        # Rebuild query string from query_params
        new_query = urlencode(query_params)
        
        # Build clean URL
        reconstructed_url = urlunparse((
            parsed_url.scheme,
            parsed_url.netloc,
            parsed_url.path,
            parsed_url.params,
            new_query,
            parsed_url.fragment
        ))

        return reconstructed_url, method, headers, cookies, query_params, body_params
