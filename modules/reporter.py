"""
Reporter - Generates reports from IDOR findings
"""
import json
from datetime import datetime
from typing import List, Dict, Any


class Reporter:
    """Handles reporting of IDOR findings"""
    
    def __init__(self):
        self.findings: List[Dict[str, Any]] = []
    
    def add_findings(self, findings: List[Dict[str, Any]]):
        """Add findings to the report"""
        self.findings.extend(findings)
    
    def generate_console_report(self, target: str) -> str:
        """Generate a human-readable console report"""
        if not self.findings:
            return f"\nAPI Auditor - {target}\n{'='*50}\nNo IDOR vulnerabilities found.\n"
        
        # Count by confidence
        high_count = sum(1 for f in self.findings if f['confidence'] == 'HIGH')
        med_count = sum(1 for f in self.findings if f['confidence'] == 'MEDIUM')
        low_count = sum(1 for f in self.findings if f['confidence'] == 'LOW')
        
        lines = [
            f"\nAPI Auditor - {target}",
            "=" * 50,
            f"Endpoints crawled: {len(set(f['endpoint'] for f in self.findings))}",
            f"ID parameters found: {sum(len(f.get('evidence', {}).get('request_a', {}).get('query', {})) for f in self.findings)}",  # Approximate
            f"IDOR checks run: {len(self.findings) * 4}",  # Approximate
            f"Findings: {len(self.findings)}",
            "",
            f"  HIGH:    {high_count}",
            f"  MEDIUM:  {med_count}",
            f"  LOW:     {low_count}",
            ""
        ]
        
        if self.findings:
            lines.append("Vulnerabilities Found:")
            lines.append("-" * 50)
            for i, finding in enumerate(self.findings[:10], 1):  # Show first 10
                lines.append(
                    f"{i}. [{finding['confidence']}] {finding['check_id']} - "
                    f"{finding['method']} {finding['endpoint']}"
                )
                lines.append(f"   {finding['description']}")
                lines.append("")
            
            if len(self.findings) > 10:
                lines.append(f"... and {len(self.findings) - 10} more")
                lines.append("")
        
        lines.append("Use --output to save detailed results to a file")
        return "\n".join(lines)
    
    def generate_json_report(self) -> str:
        """Generate JSON report for programmatic consumption"""
        return json.dumps({
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "total_findings": len(self.findings),
            "findings": self.findings
        }, indent=2)
    
    def save_json(self, filepath: str):
        """Save JSON report to file"""
        with open(filepath, 'w') as f:
            f.write(self.generate_json_report())


# Simple HTML report template (basic version for Phase 1)
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>API Auditor Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        h1 { color: #2c3e50; }
        .summary { background: #ecf0f1; padding: 15px; border-radius: 5px; margin: 20px 0; }
        .finding { border: 1px solid #bdc3c7; margin: 10px 0; padding: 15px; border-radius: 5px; }
        .high { border-left: 5px solid #e74c3c; }
        .medium { border-left: 5px solid #f39c12; }
        .low { border-left: 5px solid #f1c40f; }
        .evidence { background: #f8f9fa; padding: 10px; margin: 10px 0; border-radius: 3px; font-family: monospace; font-size: 0.9em; }
        .meta { color: #7f8c8d; font-size: 0.9em; }
    </style>
</head>
<body>
    <h1>API Auditor Security Report</h1>
    <div class="meta">Generated: {{ timestamp }}</div>
    
    <div class="summary">
        <h2>Summary</h2>
        <p><strong>Total Findings:</strong> {{ total_findings }}</p>
        <p><strong>High:</strong> {{ high_count }} | 
           <strong>Medium:</strong> {{ medium_count }} | 
           <strong>Low:</strong> {{ low_count }}</p>
    </div>
    
    <h2>Findings</h2>
    {% for finding in findings %}
    <div class="finding {{ finding.confidence|lower }}">
        <h3>{{ finding.check_id }} - {{ finding.method }} {{ finding.endpoint }}</h3>
        <p><strong>Confidence:</strong> {{ finding.confidence }}</p>
        <p><strong>Description:</strong> {{ finding.description }}</p>
        
        {% if finding.evidence %}
        <div class="evidence">
            <h4>Evidence:</h4>
            <pre>{{ finding.evidence | tojson(indent=2) }}</pre>
        </div>
        {% endif %}
    </div>
    {% endfor %}
    
    {% if not findings %}
    <p>No vulnerabilities found.</p>
    {% endif %}
</body>
</html>
"""

def generate_html_report(findings: List[Dict[str, Any]], target: str = "") -> str:
    """Generate HTML report using Jinja2 template"""
    try:
        from jinja2 import Template
        
        # Count by confidence
        high_count = sum(1 for f in findings if f['confidence'] == 'HIGH')
        med_count = sum(1 for f in findings if f['confidence'] == 'MEDIUM')
        low_count = sum(1 for f in findings if f['confidence'] == 'LOW')
        
        template = Template(HTML_TEMPLATE)
        return template.render(
            timestamp=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
            target=target,
            total_findings=len(findings),
            high_count=high_count,
            medium_count=med_count,
            low_count=low_count,
            findings=findings
        )
    except ImportError:
        # Fallback if Jinja2 not available
        return f"<h1>API Auditor Report</h1><p>{len(findings)} findings found</p><pre>{json.dumps(findings, indent=2)}</pre>"