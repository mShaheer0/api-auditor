import re
from typing import List, Optional, Dict, Set
from dataclasses import dataclass


@dataclass
class PathMatch:
    """Result of matching a concrete path to a template."""
    template: str
    params: Dict[str, str]
    confidence: float


class PathMatcher:
    """Matches concrete API paths to OpenAPI path templates."""

    def __init__(self, spec_paths: List[str]):
        self.spec_paths = spec_paths
        self._compiled_patterns: List[tuple] = []
        self._compile_patterns()

    def _compile_patterns(self):
        """Pre-compile regex patterns from OpenAPI path templates."""
        for template in self.spec_paths:
            pattern_str = self._template_to_regex(template)
            try:
                compiled = re.compile(pattern_str)
                param_names = re.findall(r'\{([^}]+)\}', template)
                self._compiled_patterns.append((compiled, template, param_names))
            except re.error:
                continue

    def _template_to_regex(self, template: str) -> str:
        """Convert OpenAPI path template to regex pattern."""
        pattern = re.escape(template)
        pattern = re.sub(r'\\\{[^}]+\\\}', r'([^/]+)', pattern)
        return f'^{pattern}$'

    def match(self, concrete_path: str) -> Optional[PathMatch]:
        """Match a concrete path to the best template."""
        # Strip query parameters and fragment
        path_only = concrete_path.split('?')[0].split('#')[0]
        best_match = None
        best_confidence = 0.0

        for compiled, template, param_names in self._compiled_patterns:
            match = compiled.match(path_only)
            if match:
                params = dict(zip(param_names, match.groups()))
                confidence = self._calculate_confidence(template, path_only, params)
                if confidence > best_confidence:
                    best_confidence = confidence
                    best_match = PathMatch(template, params, confidence)

        return best_match

    def _calculate_confidence(self, template: str, concrete: str, params: Dict[str, str]) -> float:
        """Calculate match confidence based on static segment overlap."""
        template_segments = [s for s in template.split('/') if s and not s.startswith('{')]
        concrete_segments = [s for s in concrete.split('/') if s]

        if not template_segments:
            return 0.5

        static_matches = sum(1 for s in template_segments if s in concrete_segments)
        return static_matches / len(template_segments)

    def find_all_matches(self, concrete_path: str, threshold: float = 0.3) -> List[PathMatch]:
        """Find all templates matching above threshold."""
        path_only = concrete_path.split('?')[0].split('#')[0]
        matches = []
        for compiled, template, param_names in self._compiled_patterns:
            match = compiled.match(path_only)
            if match:
                params = dict(zip(param_names, match.groups()))
                confidence = self._calculate_confidence(template, path_only, params)
                if confidence >= threshold:
                    matches.append(PathMatch(template, params, confidence))
        return sorted(matches, key=lambda m: m.confidence, reverse=True)

    def reverse_match(self, template: str, params: Dict[str, str]) -> str:
        """Generate concrete path from template and parameters."""
        path = template
        for param_name, param_value in params.items():
            path = path.replace(f'{{{param_name}}}', param_value)
        return path

    def extract_template_params(self, template: str) -> List[str]:
        """Extract parameter names from a path template."""
        return re.findall(r'\{([^}]+)\}', template)

    def group_paths_by_template(self, paths: List[str]) -> Dict[str, List[str]]:
        """Group concrete paths by their matched template."""
        groups: Dict[str, List[str]] = {}
        for path in paths:
            match = self.match(path)
            if match:
                groups.setdefault(match.template, []).append(path)
            else:
                groups.setdefault('UNMATCHED', []).append(path)
        return groups


def load_openapi_paths(spec: dict) -> List[str]:
    """Extract all path templates from an OpenAPI spec."""
    paths = []
    for path in spec.get('paths', {}).keys():
        paths.append(path)
    return paths


def normalize_path(path: str) -> str:
    """Normalize path by removing trailing slash and duplicate slashes."""
    path = re.sub(r'/+', '/', path)
    if path.endswith('/') and len(path) > 1:
        path = path[:-1]
    return path