import pytest
import yaml
from utils.path_matcher import PathMatcher, load_openapi_paths, normalize_path


class TestNormalizePath:
    def test_removes_trailing_slash(self):
        assert normalize_path('/api/users/') == '/api/users'

    def test_keeps_root_slash(self):
        assert normalize_path('/') == '/'

    def test_collapses_duplicate_slashes(self):
        assert normalize_path('/api//users///42') == '/api/users/42'


class TestLoadOpenAPIPaths:
    def test_loads_paths_from_spec(self):
        with open('tests/fixtures/sample_spec.yaml') as f:
            spec = yaml.safe_load(f)
        paths = load_openapi_paths(spec)
        assert '/api/v1/users/{id}' in paths
        assert '/api/v1/users/{id}/posts/{postId}' in paths
        assert '/api/v1/orders/{orderId}' in paths
        assert len(paths) == 5


class TestPathMatcher:
    @pytest.fixture
    def matcher(self):
        with open('tests/fixtures/sample_spec.yaml') as f:
            spec = yaml.safe_load(f)
        paths = load_openapi_paths(spec)
        return PathMatcher(paths)

    def test_match_simple_path(self, matcher):
        match = matcher.match('/api/v1/users/42')
        assert match is not None
        assert match.template == '/api/v1/users/{id}'
        assert match.params == {'id': '42'}
        assert match.confidence > 0.5

    def test_match_nested_path(self, matcher):
        match = matcher.match('/api/v1/users/42/posts/123')
        assert match is not None
        assert match.template == '/api/v1/users/{id}/posts/{postId}'
        assert match.params == {'id': '42', 'postId': '123'}

    def test_match_uuid_path(self, matcher):
        uuid = '550e8400-e29b-41d4-a716-446655440000'
        match = matcher.match(f'/api/v1/orders/{uuid}')
        assert match is not None
        assert match.template == '/api/v1/orders/{orderId}'
        assert match.params == {'orderId': uuid}

    def test_no_match_for_unknown_path(self, matcher):
        match = matcher.match('/api/v1/unknown/42')
        assert match is None

    def test_match_with_query_params_ignored(self, matcher):
        match = matcher.match('/api/v1/search?q=test&user_id=42')
        assert match is not None
        assert match.template == '/api/v1/search'

    def test_find_all_matches(self, matcher):
        matches = matcher.find_all_matches('/api/v1/users/42')
        assert len(matches) >= 1
        assert matches[0].template == '/api/v1/users/{id}'

    def test_reverse_match(self, matcher):
        path = matcher.reverse_match('/api/v1/users/{id}', {'id': '99'})
        assert path == '/api/v1/users/99'

    def test_extract_template_params(self, matcher):
        params = matcher.extract_template_params('/api/v1/users/{id}/posts/{postId}')
        assert params == ['id', 'postId']

    def test_group_paths_by_template(self, matcher):
        paths = [
            '/api/v1/users/42',
            '/api/v1/users/43',
            '/api/v1/orders/550e8400-e29b-41d4-a716-446655440000',
            '/api/v1/unknown/999'
        ]
        groups = matcher.group_paths_by_template(paths)
        assert '/api/v1/users/{id}' in groups
        assert len(groups['/api/v1/users/{id}']) == 2
        assert 'UNMATCHED' in groups
        assert len(groups['UNMATCHED']) == 1

    def test_confidence_scoring(self, matcher):
        match1 = matcher.match('/api/v1/users/42')
        match2 = matcher.match('/api/v1/orders/550e8400-e29b-41d4-a716-446655440000')
        assert match1.confidence >= match2.confidence