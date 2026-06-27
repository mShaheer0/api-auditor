import re
import json
from typing import List, Optional
from dataclasses import dataclass


@dataclass
class IDMatch:
    """Represents a detected ID in a URL or request body."""
    value: str
    type: str  # 'numeric' or 'uuid'
    location: str  # 'path', 'query', 'body'
    param_name: Optional[str] = None


# Common ID parameter names to prioritize
ID_PARAM_NAMES = {
    'id', 'user_id', 'userid', 'account_id', 'accountid', 'order_id', 'orderid',
    'post_id', 'postid', 'product_id', 'productid', 'item_id', 'itemid',
    'customer_id', 'customerid', 'session_id', 'sessionid', 'token_id', 'tokenid',
    'resource_id', 'resourceid', 'entity_id', 'entityid', 'object_id', 'objectid',
    'uuid', 'guid', 'key', 'profile_id', 'profileid', 'postid', 'post_id'
}

NUMERIC_ID_PATTERN = re.compile(r'\b\d{1,19}\b')
UUID_PATTERN = re.compile(
    r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
    re.IGNORECASE
)

PATH_PARAM_PATTERN = re.compile(r'/([^/?#]+)')
QUERY_PARAM_PATTERN = re.compile(r'(?:[?&]|^)([^=]+)=([^&]*)')


def detect_ids_in_path(path: str) -> List[IDMatch]:
    """Detect numeric IDs and UUIDs in URL path segments."""
    matches = []
    for segment in path.split('/'):
        if not segment:
            continue
        numeric_match = NUMERIC_ID_PATTERN.fullmatch(segment)
        if numeric_match:
            matches.append(IDMatch(
                value=numeric_match.group(),
                type='numeric',
                location='path'
            ))
            continue
        uuid_match = UUID_PATTERN.fullmatch(segment)
        if uuid_match:
            matches.append(IDMatch(
                value=uuid_match.group(),
                type='uuid',
                location='path'
            ))
    return matches


def detect_ids_in_query(query: str) -> List[IDMatch]:
    """Detect numeric IDs and UUIDs in query parameters."""
    matches = []
    for match in QUERY_PARAM_PATTERN.finditer(query):
        param_name, param_value = match.groups()
        # Only consider known ID parameter names
        if param_name.lower() not in ID_PARAM_NAMES:
            continue
        numeric_match = NUMERIC_ID_PATTERN.fullmatch(param_value)
        if numeric_match:
            matches.append(IDMatch(
                value=numeric_match.group(),
                type='numeric',
                location='query',
                param_name=param_name
            ))
            continue
        uuid_match = UUID_PATTERN.fullmatch(param_value)
        if uuid_match:
            matches.append(IDMatch(
                value=uuid_match.group(),
                type='uuid',
                location='query',
                param_name=param_name
            ))
    return matches


def detect_ids_in_body(body: str, content_type: str = '') -> List[IDMatch]:
    """Detect numeric IDs and UUIDs in request body (JSON/form-data)."""
    matches = []
    if not body:
        return matches

    if 'application/json' in content_type:
        import json
        try:
            data = json.loads(body)
            matches.extend(_extract_ids_from_json(data))
        except json.JSONDecodeError:
            pass
    elif 'application/x-www-form-urlencoded' in content_type:
        for match in QUERY_PARAM_PATTERN.finditer(body):
            param_name, param_value = match.groups()
            if param_name.lower() not in ID_PARAM_NAMES:
                continue
            numeric_match = NUMERIC_ID_PATTERN.fullmatch(param_value)
            if numeric_match:
                matches.append(IDMatch(
                    value=numeric_match.group(),
                    type='numeric',
                    location='body',
                    param_name=param_name
                ))
                continue
            uuid_match = UUID_PATTERN.fullmatch(param_value)
            if uuid_match:
                matches.append(IDMatch(
                    value=uuid_match.group(),
                    type='uuid',
                    location='body',
                    param_name=param_name
                ))
    return matches


def _extract_ids_from_json(data: any, path: str = '') -> List[IDMatch]:
    """Recursively extract IDs from JSON data."""
    matches = []
    if isinstance(data, dict):
        for key, value in data.items():
            new_path = f"{path}.{key}" if path else key
            matches.extend(_extract_ids_from_json(value, new_path))
    elif isinstance(data, list):
        for i, item in enumerate(data):
            matches.extend(_extract_ids_from_json(item, f"{path}[{i}]"))
    elif isinstance(data, str):
        numeric_match = NUMERIC_ID_PATTERN.fullmatch(data)
        if numeric_match:
            matches.append(IDMatch(
                value=numeric_match.group(),
                type='numeric',
                location='body',
                param_name=path
            ))
        else:
            uuid_match = UUID_PATTERN.fullmatch(data)
            if uuid_match:
                matches.append(IDMatch(
                    value=uuid_match.group(),
                    type='uuid',
                    location='body',
                    param_name=path
                ))
    elif isinstance(data, (int, float)) and not isinstance(data, bool):
        # Handle numeric JSON values (int/float)
        param_name = path.split('.')[-1] if '.' in path else path
        if param_name.lower() in ID_PARAM_NAMES:
            matches.append(IDMatch(
                value=str(data),
                type='numeric',
                location='body',
                param_name=path
            ))
    return matches


def detect_all_ids(url: str, body: str = '', content_type: str = '') -> List[IDMatch]:
    """Detect all IDs in a URL and optional request body."""
    from urllib.parse import urlparse, parse_qs

    matches = []
    parsed = urlparse(url)

    matches.extend(detect_ids_in_path(parsed.path))
    matches.extend(detect_ids_in_query(parsed.query))
    matches.extend(detect_ids_in_body(body, content_type))

    return matches


def generate_tampered_value(original: str, id_type: str) -> str:
    """Generate a tampered value for IDOR testing."""
    if id_type == 'numeric':
        try:
            return str(int(original) + 1)
        except ValueError:
            return original
    elif id_type == 'uuid':
        return '00000000-0000-0000-0000-000000000000'
    return original