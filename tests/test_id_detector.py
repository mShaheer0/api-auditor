import pytest
from utils.id_detector import (
    detect_ids_in_path,
    detect_ids_in_query,
    detect_ids_in_body,
    detect_all_ids,
    generate_tampered_value,
    IDMatch
)


class TestDetectIdsInPath:
    def test_numeric_id_in_path(self):
        matches = detect_ids_in_path('/api/users/42')
        assert len(matches) == 1
        assert matches[0].value == '42'
        assert matches[0].type == 'numeric'
        assert matches[0].location == 'path'

    def test_uuid_in_path(self):
        uuid = '550e8400-e29b-41d4-a716-446655440000'
        matches = detect_ids_in_path(f'/api/orders/{uuid}')
        assert len(matches) == 1
        assert matches[0].value == uuid
        assert matches[0].type == 'uuid'

    def test_multiple_ids_in_path(self):
        matches = detect_ids_in_path('/api/users/42/posts/123')
        assert len(matches) == 2
        assert matches[0].value == '42'
        assert matches[1].value == '123'

    def test_no_id_in_path(self):
        matches = detect_ids_in_path('/api/users/profile')
        assert len(matches) == 0

    def test_numeric_id_not_matched_in_mixed_segment(self):
        matches = detect_ids_in_path('/api/users/user42')
        assert len(matches) == 0


class TestDetectIdsInQuery:
    def test_numeric_id_in_query(self):
        matches = detect_ids_in_query('user_id=42&limit=10')
        assert len(matches) == 1
        assert matches[0].value == '42'
        assert matches[0].param_name == 'user_id'

    def test_uuid_in_query(self):
        uuid = '550e8400-e29b-41d4-a716-446655440000'
        matches = detect_ids_in_query(f'order_id={uuid}')
        assert len(matches) == 1
        assert matches[0].value == uuid
        assert matches[0].param_name == 'order_id'

    def test_multiple_ids_in_query(self):
        matches = detect_ids_in_query('user_id=42&post_id=123&limit=10')
        assert len(matches) == 2


class TestDetectIdsInBody:
    def test_numeric_id_in_json_body(self):
        body = '{"user_id": 42, "name": "John"}'
        matches = detect_ids_in_body(body, 'application/json')
        assert len(matches) == 1
        assert matches[0].value == '42'
        assert matches[0].param_name == 'user_id'

    def test_uuid_in_json_body(self):
        uuid = '550e8400-e29b-41d4-a716-446655440000'
        body = f'{{"order_id": "{uuid}"}}'
        matches = detect_ids_in_body(body, 'application/json')
        assert len(matches) == 1
        assert matches[0].value == uuid

    def test_nested_ids_in_json_body(self):
        body = '{"user": {"id": 42}, "posts": [{"id": 1}, {"id": 2}]}'
        matches = detect_ids_in_body(body, 'application/json')
        assert len(matches) == 3

    def test_form_urlencoded_body(self):
        body = 'user_id=42&name=John'
        matches = detect_ids_in_body(body, 'application/x-www-form-urlencoded')
        assert len(matches) == 1
        assert matches[0].value == '42'
        assert matches[0].param_name == 'user_id'

    def test_empty_body(self):
        matches = detect_ids_in_body('', 'application/json')
        assert len(matches) == 0


class TestDetectAllIds:
    def test_full_url_with_query_and_path_ids(self):
        url = 'https://api.example.com/api/users/42/posts/123?user_id=99'
        matches = detect_all_ids(url)
        assert len(matches) == 3
        path_matches = [m for m in matches if m.location == 'path']
        query_matches = [m for m in matches if m.location == 'query']
        assert len(path_matches) == 2
        assert len(query_matches) == 1

    def test_url_with_body(self):
        url = 'https://api.example.com/api/users/42'
        body = '{"user_id": 42, "profile_id": 99}'
        matches = detect_all_ids(url, body, 'application/json')
        assert len(matches) == 3


class TestGenerateTamperedValue:
    def test_numeric_increment(self):
        assert generate_tampered_value('42', 'numeric') == '43'
        assert generate_tampered_value('999', 'numeric') == '1000'

    def test_uuid_returns_null_uuid(self):
        result = generate_tampered_value('550e8400-e29b-41d4-a716-446655440000', 'uuid')
        assert result == '00000000-0000-0000-0000-000000000000'

    def test_invalid_numeric_returns_original(self):
        assert generate_tampered_value('abc', 'numeric') == 'abc'