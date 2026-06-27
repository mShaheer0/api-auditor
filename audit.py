"""
API Auditor - Main CLI entry point
"""
import click
import sys
import os

# Add the current directory to Python path so we can import modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.auth import AuthManager
from modules.crawler import Crawler
from modules.engine import IDOREngine
from modules.reporter import Reporter, generate_html_report


@click.command()
@click.option('--domain', required=True, help='Target domain to scan (e.g., api.example.com)')
@click.option('--auto-register', is_flag=True, help='Enable Tier 1: Automatic registration')
@click.option('--user-a', help='Credentials for User A (email:password)')
@click.option('--user-b', help='Credentials for User B (email:password)')
@click.option('--token-a', help='Bearer token for User A')
@click.option('--token-b', help='Bearer token for User B')
@click.option('--output', default='report.html', help='Output report file path')
@click.option('--depth', default=2, help='Crawl depth for katana (default: 2)')
@click.option('--timeout', default=10, help='Request timeout in seconds (default: 10)')
@click.option('--verbose', is_flag=True, help='Enable verbose output')
@click.option('--no-retry', is_flag=True, help='Disable auth retry checks')
def main(domain, auto_register, user_a, user_b, token_a, token_b, 
         output, depth, timeout, verbose, no_retry):
    """
    API Auditor - Automatic IDOR vulnerability scanner for REST APIs
    
    Examples:
    
    # Full auto (Tier 1)
    python audit.py --domain api.example.com --auto-register
    
    # Semi-auto (Tier 2)
    python audit.py --domain api.example.com \\
        --user-a userA@test.com:password123 \\
        --user-b userB@test.com:password456
    
    # Manual (Tier 3)
    python audit.py --domain api.example.com \\
        --token-a "Bearer abc123" \\
        --token-b "Bearer xyz789"
    """
    
    # Validate authentication options
    auth_methods = sum([
        bool(auto_register),
        bool(user_a and user_b),
        bool(token_a and token_b)
    ])
    
    if auth_methods == 0:
        click.echo("Error: Must specify one of: --auto-register, --user-a/--user-b, or --token-a/--token-b", err=True)
        sys.exit(1)
    
    if auth_methods > 1:
        click.echo("Error: Specify only one authentication method", err=True)
        sys.exit(1)
    
    if verbose:
        click.echo(f"[+] Target: {domain}")
        if auto_register:
            click.echo("[+] Authentication: Tier 1 (Auto-register)")
        elif user_a and user_b:
            click.echo("[+] Authentication: Tier 2 (Credentials)")
        else:
            click.echo("[+] Authentication: Tier 3 (Manual tokens)")
    
    try:
        # Step 1: Get authentication tokens
        if verbose:
            click.echo("[+] Obtaining authentication tokens...")
        
        auth_manager = AuthManager()
        try:
            if auto_register:
                # TODO: Implement auto-registration
                click.echo("Error: Auto-registration not yet implemented", err=True)
                sys.exit(1)
            elif user_a and user_b:
                # TODO: Implement credential-based login
                click.echo("Error: Credential-based login not yet implemented", err=True)
                sys.exit(1)
            else:
                # Use provided tokens directly
                # Strip 'Bearer ' prefix if present for internal use
                clean_token_a = token_a[7:] if token_a.startswith("Bearer ") else token_a
                clean_token_b = token_b[7:] if token_b.startswith("Bearer ") else token_b
        except Exception as e:
            click.echo(f"Authentication failed: {e}", err=True)
            sys.exit(1)
        
        if verbose:
            click.echo("[+] Tokens acquired successfully")
        
        # Step 2: Crawl the API
        if verbose:
            click.echo(f"[+] Crawling API with depth {depth}...")
        
        crawler = Crawler()
        traffic = crawler.crawl(domain, clean_token_a, depth=depth, timeout=timeout)
        
        if verbose:
            click.echo(f"[+] Crawled {len(traffic)} endpoints")
        
        # Step 3: Analyze for IDOR vulnerabilities
        if verbose:
            click.echo("[+] Analyzing for IDOR vulnerabilities...")
        
        engine = IDOREngine()
        findings_raw = engine.analyze(traffic, clean_token_a, clean_token_b)
        engine.close()
        
        # Step 4: Generate report
        if verbose:
            click.echo("[+] Generating report...")
        
        reporter = Reporter()
        reporter.add_findings(findings_raw)
        
        # Console output
        console_output = reporter.generate_console_report(domain)
        click.echo(console_output)
        
        # File output
        if output.endswith('.html'):
            html_report = generate_html_report(findings_raw, domain)
            with open(output, 'w') as f:
                f.write(html_report)
            if verbose:
                click.echo(f"[+] HTML report saved to: {output}")
        else:
            reporter.save_json(output)
            if verbose:
                click.echo(f"[+] JSON report saved to: {output}")
                
    except Exception as e:
        if verbose:
            import traceback
            traceback.print_exc()
        click.echo(f"Error: {e}", err=True)
        sys.exit(1)


if __name__ == '__main__':
    main()