"""
Crawler - Wrapper around katana for API endpoint discovery
"""
import subprocess
import json
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse


class Crawler:
    """Wrapper around katana for crawling APIs"""
    
    def crawl(self, domain: str, token: str, depth: int = 2, timeout: int = 10) -> List[Dict[str, Any]]:
        """
        Crawl the target domain using katana and return structured traffic data
        
        Args:
            domain: Target domain (e.g., api.example.com)
            token: Bearer token for authentication
            depth: Crawl depth (default: 2)
            timeout: Request timeout in seconds (default: 10)
            
        Returns:
            List of traffic records in the format expected by the engine
        """
        # Build katana command
        cmd = [
            'katana',
            '-u', f'https://{domain}',
            '-jc',  # Enable JavaScript crawling
            '-silent',  # Only output JSON
            '-depth', str(depth),
            '-timeout', str(timeout),
            '-H', f'Authorization: Bearer {token}'
        ]
        
        try:
            # Run katana and capture output
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30  # Process timeout
            )
            
            if result.returncode != 0:
                raise RuntimeError(f"Katana failed: {result.stderr}")
            
            # Parse the JSON output
            traffic = []
            for line in result.stdout.strip().split('\n'):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    # Convert katana format to our internal format
                    formatted = self._katana_to_traffic(record)
                    if formatted:
                        traffic.append(formatted)
                except json.JSONDecodeError:
                    # Skip invalid JSON lines
                    continue
            
            return traffic
            
        except subprocess.TimeoutExpired:
            raise RuntimeError("Katana scan timed out")
        except FileNotFoundError:
            raise RuntimeError(
                "Katana not found. Please install it with: "
                "go install github.com/projectdiscovery/katana/cmd/katana@latest"
            )
    
    def _katana_to_traffic(self, katana_record: dict) -> dict:
        """
        Convert katana's JSON output to our internal traffic format
        
        Expected katana format (simplified):
        {
            "request": {
                "method": "GET",
                "url": "https://example.com/api/users/1",
                "header": {"Authorization": "Bearer xxx"},
                "body": ""
            },
            "response": {
                "status_code": 200,
                "header": {"Content-Type": "application/json"},
                "body": "{\"id\":1,\"name\":\"test\"}"
            }
        }
        """
        try:
            req = katana_record.get('request', {})
            resp = katana_record.get('response', {})
            
            url = req.get('url', '')
            parsed = urlparse(url)
            
            return {
                "method": req.get('method', '').upper(),
                "url": url,
                "path": parsed.path,
                "request_headers": req.get('header', {}),
                "request_body": req.get('body') if req.get('body') else None,
                "response_status": resp.get('status_code', 0),
                "response_headers": resp.get('header', {}),
                "response_body": resp.get('body') if resp.get('body') else None
            }
        except Exception:
            # If we can't parse the record, skip it
            return None