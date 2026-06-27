"""
Auth Manager - Handles 3-tier authentication system
"""
import httpx
from typing import Optional, Tuple
from urllib.parse import urljoin


class AuthError(Exception):
    """Authentication error"""
    pass


class AuthManager:
    """Handles the 3-tier authentication system"""
    
    def acquire_tokens(self, domain: str, auto_register: bool, 
                      user_a: str, user_b: str, 
                      token_a: str, token_b: str) -> tuple[str, str]:
        """
        Acquire two authentication tokens using the 3-tier approach:
        Tier 1: Auto-registration
        Tier 2: Credential-based login
        Tier 3: Manual token provision
        
        Returns:
            Tuple of (token_a, token_b)
        """
        # Tier 3: If tokens are provided directly, use them
        if token_a and token_b:
            # Check if they look like credentials (contain ':') or tokens
            if ':' not in token_a and ':' not in token_b:
                return token_a, token_b
        
        # TODO: Implement Tier 2 (credential-based login) and Tier 1 (auto-registration)
        # For Phase 1, we'll require manual tokens
        
        # If we get here, we need to ask for credentials or tokens
        raise AuthError(
            "Could not obtain two tokens. Use --auto-register, "
            "provide --user-a and --user-b, or provide --token-a and --token-b"
        )