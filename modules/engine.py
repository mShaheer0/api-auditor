"""
IDOR Detection Engine - Performs the 4 IDOR checks with confidence scoring
"""
from typing import List, Dict, Any
from urllib.parse import urlparse, parse_qs, urljoin
import httpx
from utils.id_detector import detect_all_ids, IDMatch
from utils.path_matcher import PathMatcher


class Finding:
    """Represents a potential IDOR vulnerability"""
    def __init__(self, check_id: str, endpoint: str, method: str, 
                 confidence: str, description: str, evidence: dict):
        self.check_id = check_id
        self.endpoint = endpoint
        self.method = method
        self.confidence = confidence  # HIGH, MEDIUM, LOW
        self.description = description
        self.evidence = evidence
    
    def to_dict(self) -> dict:
        return {
            "check": self.check_id,
            "endpoint": self.endpoint,
            "method": self.method,
            "confidence": self.confidence,
            "description": self.description,
            "evidence": self.evidence
        }


class IDOREngine:
    """Engine for detecting IDOR vulnerabilities"""
    
    def __init__(self):
        self.http_client = httpx.Client(timeout=10.0)
    
    def analyze(self, traffic: List[Dict[str, Any]], token_a: str, token_b: str) -> List[Dict[str, Any]]:
        """
        Analyze traffic for IDOR vulnerabilities
        
        Args:
            traffic: List of HTTP request/response records
            token_a: User A's token
            token_b: User B's token
            
        Returns:
            List of findings (as dictionaries)
        """
        findings = []
        
        # Process each request that has IDs
        for record in traffic:
            # Skip if no request body or it's empty
            if not record.get("request_body") and not record.get("path"):
                continue
            
            # Detect IDs in the request
            ids = detect_all_ids(
                record["url"], 
                record.get("request_body") or "", 
                self._get_content_type(record.get("request_headers", {}))
            )
            
            # For each ID found, run the 4 checks
            for id_match in ids:
                # Check 1: Token swap (horizontal IDOR)
                findings.extend(self._check_token_swap(record, id_match, token_b))
                
                # Check 2: ID tampering
                findings.extend(self._check_id_tampering(record, id_match, token_a))
                
                # Check 3: Parameter pollution
                findings.extend(self._check_param_pollution(record, id_match, token_a))
        
        # Check 4: Response comparison (confidence scoring) - done during checks
        
        return [f.to_dict() for f in findings]
    
    def _get_content_type(self, headers: dict) -> str:
        """Extract content-type from headers"""
        content_type = headers.get('content-type', headers.get('Content-Type', ''))
        return content_type.split(';')[0].strip().lower() if content_type else ''
    
    def _check_token_swap(self, record: dict, id_match: IDMatch, token_b: str) -> List[Finding]:
        """
        Check 1: Horizontal IDOR (token swap)
        Take User A's request and replay with User B's token
        """
        findings = []
        
        # Create modified request with token B
        modified_request = self._replace_token_in_request(
            record, token_b, "Bearer " + token_b.split(" ")[-1] if token_b.startswith("Bearer ") else token_b
        )
        
        if modified_request:
            try:
                # Send the request with token B
                resp_b = self._send_request(modified_request)
                
                # Get original response (with token A) - we already have it from traffic
                resp_a_status = record.get("response_status", 0)
                resp_a_body = record.get("response_body", "")
                
                # Check if we got a successful response with token B
                if resp_b and resp_b.status_code == 200 and resp_a_status == 200:
                    # Compare responses to determine confidence
                    confidence = self._calculate_confidence(
                        resp_a_body, 
                        resp_b.text, 
                        id_match
                    )
                    
                    if confidence != "NONE":
                        findings.append(Finding(
                            check_id="IDOR-01",
                            endpoint=self._extract_endpoint(pattern=None, url=record["url"]),
                            method=record["method"],
                            confidence=confidence,
                            description=f"User B token accessed User A's resource (ID: {id_match.value}) and received {confidence.lower()} confidence response",
                            evidence={
                                "request_a": {
                                    "method": record["method"],
                                    "url": record["url"],
                                    "headers": {**record.get("request_headers", {}), 
                                              "Authorization": f"Bearer {_extract_token(token_a)}"},
                                    "body": record.get("request_body")
                                },
                                "request_b": {
                                    "method": record["method"],
                                    "url": self._replace_id_in_url(
                                        record["url"], 
                                        id_match.value, 
                                        f"FUZZ_{id_match.type}"
                                    ),
                                    "headers": {"Authorization": f"Bearer {_extract_token(token_b)}"},
                                    "body": record.get("request_body")
                                },
                                "response_a": {
                                    "status": resp_a_status,
                                    "body": str(resp_a_body)[:500]  # Limit size
                                },
                                "response_b": {
                                    "status": resp_b.status_code,
                                    "body": resp_b.text[:500]  # Limit size
                                }
                            }
                        ))
            except Exception:
                # If request fails, skip this check
                pass
        
        return [f.to_dict() for f in findings]
    
    def _check_id_tampering(self, record: dict, id_match: IDMatch, token_a: str) -> List[Finding]:
        """
        Check 2: ID tampering
        Take User A's request, modify the ID, and replay with same token
        """
        findings = []
        
        # Generate a tampered ID
        tampered_value = self._get_tampered_value(id_match)
        
        # Create modified request with tampered ID
        modified_request = self._create_tampered_request(
            record, id_match, tampered_value, token_a
        )
        
        if modified_request:
            try:
                # Send the request with tampered ID
                resp_tampered = self._send_request(modified_request)
                
                # Get original response
                resp_a_status = record.get("response_status", 0)
                resp_a_body = str(record.get("response_body", ""))
                
                # Check if we got a successful response with tampered ID
                if resp_tampered and resp_tampered.status_code == 200 and resp_a_status == 200:
                    # ID tampering succeeded - check what we got
                    confidence = self._calculate_confidence(
                        resp_a_body,
                        resp_tampered.text,
                        id_match,
                        is_tamper=True
                    )
                    
                    if confidence != "NONE":
                        findings.append(Finding(
                            check_id="IDOR-02",
                            endpoint=self._extract_endpoint(pattern=None, url=record["url"]),
                            method=record["method"],
                            confidence=confidence,
                            description=f"ID tampering successful: changed {id_match.type} ID from {id_match.value} to {tampered_value}",
                            evidence={
                                "request_original": {
                                    "method": record["method"],
                                    "url": record["url"],
                                    "headers": {**record.get("request_headers", {}), 
                                              "Authorization": f"Bearer {_extract_token(token_a)}"},
                                    "body": record.get("request_body")
                                },
                                "request_tampered": {
                                    "method": record["method"],
                                    "url": self._replace_id_in_url(
                                        record["url"], 
                                        id_match.value, 
                                        tampered_value
                                    ),
                                    "headers": {"Authorization": f"Bearer {_extract_token(token_a)}"},
                                    "body": self._replace_id_in_body(
                                        record.get("request_body") or "",
                                        id_match,
                                        tampered_value
                                    ) if record.get("request_body") else None
                                },
                                "response_original": {
                                    "status": resp_a_status,
                                    "body": str(resp_a_body)[:500]
                                },
                                "response_tampered": {
                                    "status": resp_tampered.status_code,
                                    "body": resp_tampered.text[:500]
                                }
                            }
                        ))
            except Exception:
                # If request fails, skip this check
                pass
        
        return [f.to_dict() for f in findings]
    
    def _check_param_pollution(self, record: dict, id_match: IDMatch, token_a: str) -> List[Finding]:
        """
        Check 4: Parameter pollution
        Try adding common ID parameter names to see if they override auth context
        """
        findings = []
        
        # Common parameter names to try for pollution
        poll_params = ["user_id", "account_id", "owner_id", "id", "uid"]
        
        # Remove the current param name from the list to avoid duplicates
        if id_match.param_name and id_match.param_name.lower() in [p.lower() for p in poll_params]:
            poll_params = [p for p in poll_params if p.lower() != id_match.param_name.lower()]
        
        for param_name in poll_params[:3]:  # Limit to 3 to avoid too many requests
            # Create request with polluted parameter
            try:
                polluted_url = self._add_query_param(
                    record["url"], 
                    param_name, 
                    id_match.value  # Try with the same ID first
                )
                
                headers = dict(record.get("request_headers", {}))
                # Replace Authorization header with token A
                auth_header = f"Bearer {_extract_token(token_a)}" if token_a else None
                if auth_header:
                    headers["Authorization"] = auth_header
                elif "Authorization" in headers:
                    del headers["Authorization"]  # Remove if no token
                
                # Make the request
                resp = self.http_client.request(
                    method=record["method"],
                    url=polluted_url,
                    headers=headers,
                    content=record.get("request_body")
                )
                
                # Check if we got a successful response (indicating potential IDOR via param pollution)
                if resp.status_code == 200 and record.get("response_status", 0) == 200:
                    # This is interesting - we got a 200 with an extra parameter
                    # Could indicate the API is using the parameter we injected
                    findings.append(Finding(
                        check_id="IDOR-04",
                        endpoint=self._extract_endpoint(pattern=None, url=record["url"]),
                        method=record["method"],
                        confidence="LOW",  # Start low, could be upgraded based on response comparison
                        description=f"Parameter pollution detected: added {param_name}={id_match.value}",
                        evidence={
                            "request_original": {
                                "method": record["method"],
                                "url": record["url"],
                                "headers": {**record.get("request_headers", {}), 
                                          "Authorization": f"Bearer {_extract_token(token_a)}" if token_a else ""},
                                "body": record.get("request_body")
                            },
                            "request_polluted": {
                                "method": record["method"],
                                "url": polluted_url,
                                "headers": {"Authorization": f"Bearer {_extract_token(token_a)}"} if token_a else {},
                                "body": record.get("request_body")
                            },
                            "response_original": {
                                "status": resp_a_status,
                                "body": str(record.get("response_body", ""))[:500]
                            },
                            "response_polluted": {
                                "status": resp.status_code,
                                "body": resp.text[:500]
                            }
                        }
                    ))
            except Exception:
                continue  # Try next parameter
        
        return [f.to_dict() for f in findings]
    
    def _replace_token_in_request(self, record: dict, new_token: str, auth_header_value: str) -> dict:
        """Create a copy of the request with a different token"""
        new_record = dict(record)
        new_headers = dict(record.get("request_headers", {}))
        new_headers["Authorization"] = auth_header_value
        new_record["request_headers"] = new_headers
        return new_record
    
    def _replace_id_in_url(self, url: str, old_id: str, new_id: str) -> str:
        """Replace an ID in the URL path"""
        # Replace in path segments
        parsed = urlparse(url)
        path_parts = parsed.path.split('/')
        new_path_parts = []
        
        for part in path_parts:
            if part == old_id:
                new_path_parts.append(new_id)
            else:
                new_path_parts.append(part)
        
        new_path = '/'.join(new_path_parts)
        return f"{parsed.scheme}://{parsed.netloc}{new_path}?{parsed.query}" if parsed.query else f"{parsed.scheme}://{parsed.netloc}{new_path}"
    
    def _replace_id_in_body(self, body: str, id_match: IDMatch, new_id: str) -> str:
        """Replace an ID in the request body"""
        if not body:
            return body
        
        content_type = self._get_content_type({})  # This should be passed in actually
        
        if 'application/json' in content_type:
            try:
                import json
                data = json.loads(body)
                # Replace the specific parameter if we know its name
                if id_match.param_name and id_match.param_name in data:
                    data[id_match.param_name] = new_id
                    return json.dumps(data)
                # Otherwise try to replace any numeric/UUID values (simplified)
                # In a real implementation, we'd traverse the JSON properly
                return str(data)  # Simplified
            except:
                return body
        elif 'application/x-www-form-urlencoded' in content_type:
            # Replace in form data
            parts = body.split('&')
            new_parts = []
            for part in parts:
                if '=' in part:
                    key, value = part.split('=', 1)
                    if key == id_match.param_name:
                        new_parts.append(f"{key}={new_id}")
                    else:
                        new_parts.append(part)
                else:
                    new_parts.append(part)
            return '&'.join(new_parts)
        
        return body  # Fallback - just return original
    
    def _add_query_param(self, url: str, param_name: str, param_value: str) -> str:
        """Add a query parameter to a URL"""
        parsed = urlparse(url)
        query_dict = parse_qs(parsed.query)
        query_dict[param_name] = [param_value]
        
        # Rebuild query string
        from urllib.parse import urlencode
        new_query = urlencode(query_dict, doseq=True)
        
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
    
    def _get_tampered_value(self, id_match: IDMatch) -> str:
        """Get a tampered version of an ID for testing"""
        if id_match.type == 'numeric':
            try:
                return str(int(id_match.value) + 1)
            except ValueError:
                return "0"
        elif id_match.type == 'uuid':
            # Return a clearly different UUID
            return "00000000-0000-0000-0000-000000000000"
        return id_match.value
    
    def _calculate_confidence(self, resp_a_body: str, resp_b_body: str, 
                            id_match: IDMatch, is_tamper: bool = False) -> str:
        """
        Calculate confidence level based on response comparison
        
        Returns: HIGH, MEDIUM, LOW, or NONE
        """
        # For tampering checks, we look for signs that we accessed unauthorized data
        if is_tamper:
            # Check if response contains PII-like data
            lower_resp = resp_b_body.lower()
            pii_indicators = ['email', 'password', 'ssn', 'ssn', 'phone', 'address', 
                            'name', 'username', 'account', 'balance', 'ssn']
            
            if any(indicator in lower_resp for indicator in pii_indicators):
                return "HIGH"
            elif len(resp_b_body) > 50:  # Substantial response
                return "MEDIUM"
            else:
                return "LOW"
        
        # For token swap checks
        # Exact match = HIGH
        if resp_a_body == resp_b_body:
            return "HIGH"
        
        # Similar structure but different values (e.g., same JSON structure, different IDs/names) = MEDIUM
        # This is simplified - a real implementation would do JSON diffing
        if self._responses_similar(resp_a_body, resp_b_body):
            return "MEDIUM"
        
        # Completely different but still successful = LOW
        if len(resp_b_body) > 20:  # Arbitrary threshold for "got something back"
            return "LOW"
        
        return "NONE"
    
    def _responses_similar(self, resp1: str, resp2: str) -> bool:
        """Simple similarity check - in reality would use proper JSON diff"""
        # Very basic check - if they're both JSON and have same structure
        try:
            import json
            data1 = json.loads(resp1)
            data2 = json.loads(resp2)
            
            # Check if they have the same keys
            if isinstance(data1, dict) and isinstance(data2, dict):
                return set(data1.keys()) == set(data2.keys())
        except:
            pass
        
        # Fallback to length similarity
        len1, len2 = len(resp1), len(resp2)
        if len1 > 0 and len2 > 0:
            ratio = min(len1, len2) / max(len1, len2)
            return ratio > 0.8  # 80% similar length
        
        return False
    
    def _extract_endpoint(self, pattern: str, url: str) -> str:
        """Extract endpoint pattern from URL"""
        try:
            parsed = urlparse(url)
            return parsed.path
        except:
            return "/"
    
    def close(self):
        """Close the HTTP client"""
        self.http_client.close()


def _extract_token(token_str: str) -> str:
    """Extract raw token from Bearer token string"""
    if token_str.startswith("Bearer "):
        return token_str[7:]  # Remove "Bearer " prefix
    return token_str