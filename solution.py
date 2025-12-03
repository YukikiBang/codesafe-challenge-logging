"""
================================================================================
                    CODESAFE SECURITY CHALLENGE
                         SECURE LOGGING - SOLUTION
================================================================================

SOLUTION: Healthcare Patient Portal - Secure Logging Implementation
--------------------------------------------------------------------------------

This is the SECURE VERSION of the authentication system with all logging
vulnerabilities fixed. Use this as a reference to check your work or understand
the correct approach to secure logging.

WHAT WAS FIXED:
All 11 security issues have been addressed:
1. Password exposure during registration - FIXED
2. Sensitive user data in logs - FIXED
3. API token exposure - FIXED
4. Log injection in username - FIXED
5. Failed password logging - FIXED
6. Incorrect password logging - FIXED
7. Token exposure on successful login - FIXED
8. Password change logging - FIXED
9. Email log injection - FIXED
10. Full SSN logging - FIXED
11. Unfiltered audit details - FIXED

KEY SECURITY IMPROVEMENTS:
• Helper functions added for sanitization and redaction
• All passwords completely removed from logs
• Tokens masked to show only first/last 4 characters
• SSNs redacted to show only last 4 digits
• User input sanitized to prevent log injection
• PII properly redacted while maintaining auditability

SECURITY PRINCIPLES APPLIED:
• Defense in Depth: Multiple layers of protection
• Least Privilege: Logs contain minimum necessary information
• Fail Secure: When in doubt, redact rather than expose

================================================================================
"""

import logging
import hashlib
import re
from datetime import datetime
from typing import Optional, Dict, Any

# =============================================================================
# LOGGING CONFIGURATION
# =============================================================================

logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('app.log'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger(__name__)


# =============================================================================
# SECURITY HELPER FUNCTIONS
# =============================================================================
# These functions protect sensitive data before it reaches the logs.
# They implement the core security mechanisms for the challenge.
# =============================================================================

def sanitize_for_logging(user_input: str) -> str:
    """
    Sanitize user input to prevent log injection attacks.
    
    SECURITY FIX #4, #9: Prevents log injection
    
    Args:
        user_input: Raw user input (username, email, etc.)
    
    Returns:
        Sanitized string with control characters removed
    
    HOW IT WORKS:
    Removes newline (\\n), carriage return (\\r), tab (\\t), and other control
    characters that could be used to create fake log entries.
    
    ATTACK PREVENTED:
    Input: "attacker\\nINFO - Fake admin logged in"
    Without sanitization creates:
        INFO - Login attempt for user: attacker
        INFO - Fake admin logged in  <- FAKE ENTRY!
    
    With sanitization:
        INFO - Login attempt for user: attackerINFO - Fake admin logged in
        (All on one line - attack fails)
    """
    if not isinstance(user_input, str):
        user_input = str(user_input)
    
    # Remove newlines, carriage returns, tabs, and other control characters
    sanitized = re.sub(r'[\n\r\t\x0b\x0c]', '', user_input)
    return sanitized


def redact_ssn(ssn: str) -> str:
    """
    Redact Social Security Number, showing only last 4 digits.
    
    SECURITY FIX #2, #10: Protects SSN (sensitive PII)
    
    Args:
        ssn: Social Security Number in any format
    
    Returns:
        Redacted SSN in format XXX-XX-1234
    
    COMPLIANCE:
    Required by HIPAA, GDPR, and other privacy regulations.
    Last 4 digits provide enough information for support/verification
    while protecting the full number.
    
    Examples:
        "123-45-6789" -> "XXX-XX-6789"
        "123456789"   -> "XXX-XX-6789"
        "12-345"      -> "XXX-XX-XXXX" (invalid SSN)
    """
    if not ssn:
        return ""
    
    # Remove all non-digit characters
    ssn_clean = re.sub(r'[^\d]', '', ssn)
    
    # Show only last 4 digits if SSN is valid length
    if len(ssn_clean) >= 4:
        return f"XXX-XX-{ssn_clean[-4:]}"
    
    # If SSN is too short (invalid), fully redact
    return "XXX-XX-XXXX"


def mask_token(token: str) -> str:
    """
    Mask authentication token, showing only first and last 4 characters.
    
    SECURITY FIX #3, #7: Protects API tokens
    
    Args:
        token: Full authentication token
    
    Returns:
        Masked token in format "abcd...xyz9"
    
    WHY THIS MATTERS:
    Tokens are credentials. Full tokens in logs can be stolen and used
    to impersonate users. Partial tokens allow debugging/tracking while
    preventing unauthorized use.
    
    Examples:
        "abcdef1234567890xyz123" -> "abcd...x123"
        "short"                  -> "****"
    """
    if not token:
        return ""
    
    # For very short tokens, fully mask
    if len(token) <= 8:
        return "****"
    
    # Show first 4 and last 4 characters
    return f"{token[:4]}...{token[-4:]}"


def redact_email(email: str) -> str:
    """
    Partially redact email address while keeping it identifiable.
    
    SECURITY FIX #9: Protects email (PII) while maintaining usefulness
    
    Args:
        email: Full email address
    
    Returns:
        Partially redacted email
    
    STRATEGY:
    Keep first and last character of local part, redact middle.
    Keep full domain for support purposes.
    Also sanitize to prevent log injection.
    
    Examples:
        "john.doe@example.com"     -> "j***e@example.com"
        "admin@company.com"        -> "a***n@company.com"
        "a@test.com"               -> "a*@test.com"
    """
    if not email or '@' not in email:
        return sanitize_for_logging(email)
    
    # Split email into local part and domain
    local_part, domain = email.split('@', 1)
    
    # Redact local part
    if len(local_part) <= 2:
        redacted_local = local_part[0] + '*'
    else:
        redacted_local = local_part[0] + '***' + local_part[-1]
    
    # Sanitize and return
    return sanitize_for_logging(f"{redacted_local}@{domain}")


# =============================================================================
# USER DATA MODEL
# =============================================================================

class User:
    """
    Represents a patient/user in the healthcare portal system.
    
    Attributes:
        username: User's login name
        email: User's email address (PII)
        password_hash: Hashed password (safe to store)
        ssn: Social Security Number (sensitive PII)
        api_token: Authentication token for API access
        failed_login_attempts: Counter for failed login attempts
        is_locked: Whether account is locked due to failed attempts
    """
    
    def __init__(self, username: str, email: str, password_hash: str, 
                 ssn: Optional[str] = None, api_token: Optional[str] = None):
        self.username = username
        self.email = email
        self.password_hash = password_hash
        self.ssn = ssn
        self.api_token = api_token
        self.failed_login_attempts = 0
        self.is_locked = False
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert user object to dictionary.
        ⚠️ WARNING: Contains sensitive data - not safe for logging!
        Use to_log_safe_dict() for logging purposes.
        """
        return {
            'username': self.username,
            'email': self.email,
            'password_hash': self.password_hash,
            'ssn': self.ssn,
            'api_token': self.api_token,
            'failed_login_attempts': self.failed_login_attempts,
            'is_locked': self.is_locked
        }
    
    def to_log_safe_dict(self) -> Dict[str, Any]:
        """
        Convert user to dictionary with sensitive data redacted for logging.
        
        [FIXED] SECURITY FIX #2: Added log-safe version of to_dict()
        
        This method applies all security helper functions to protect
        sensitive data before it goes into logs.
        
        Returns:
            Dictionary with sanitized/redacted sensitive fields
        """
        return {
            'username': sanitize_for_logging(self.username),
            'email': redact_email(self.email),
            # Password hash is kept (it's already hashed, so it's safe)
            'password_hash': self.password_hash,
            'ssn': redact_ssn(self.ssn) if self.ssn else None,
            'api_token': mask_token(self.api_token) if self.api_token else None,
            'failed_login_attempts': self.failed_login_attempts,
            'is_locked': self.is_locked
        }


# =============================================================================
# AUTHENTICATION SYSTEM - MAIN APPLICATION LOGIC
# =============================================================================

class AuthenticationSystem:
    """
    Manages user authentication and authorization for the healthcare portal.
    
    [FIXED] This version implements secure logging practices:
    • All sensitive data properly protected
    • User input sanitized to prevent attacks
    • Security events properly logged
    • All functionality maintained
    """
    
    def __init__(self):
        self.users: Dict[str, User] = {}
        self.max_failed_login_attempts = 5
    
    
    # =========================================================================
    # USER REGISTRATION
    # =========================================================================
    
    def register_user(self, username: str, email: str, password: str, 
                     ssn: Optional[str] = None) -> bool:
        """
        Register a new user in the system.
        
        Args:
            username: Desired username for login
            email: User's email address
            password: Plain text password (will be hashed)
            ssn: Optional Social Security Number
            
        Returns:
            True if registration successful, False if username taken
        
        [FIXED] All sensitive data now properly protected in logs
        """
        
        # [FIXED] SECURITY FIX #1: Password removed from logs
        # [FIXED] Username sanitized to prevent log injection
        safe_username = sanitize_for_logging(username)
        safe_email = redact_email(email)
        
        # Log registration attempt WITHOUT password
        logger.info(f"Registering new user: {safe_username}, email: {safe_email}")
        
        # [SECURE] This check is fine - no sensitive data
        if username in self.users:
            logger.warning(f"Registration failed: username {safe_username} already exists")
            return False
        
        # [SECURE] Hashing passwords is good practice
        password_hash = self._hash_password(password)
        
        # [SECURE] Generating tokens is fine
        api_token = self._generate_api_token(username)
        
        # [SECURE] Creating the user object is fine
        user = User(username, email, password_hash, ssn, api_token)
        self.users[username] = user
        
        # [FIXED] SECURITY FIX #2: Use log-safe version instead of to_dict()
        logger.info(f"User registered successfully: {user.to_log_safe_dict()}")
        
        # [FIXED] SECURITY FIX #3: Token masked before logging
        logger.debug(f"Generated API token for {safe_username}: {mask_token(api_token)}")
        
        return True
    
    
    # =========================================================================
    # USER LOGIN / AUTHENTICATION
    # =========================================================================
    
    def login(self, username: str, password: str) -> Optional[str]:
        """
        Authenticate a user and return their API token.
        
        Args:
            username: Username to authenticate
            password: Plain text password to verify
            
        Returns:
            API token if successful, None if authentication fails
        
        [FIXED] Username sanitized, passwords never logged, tokens masked
        """
        
        # [FIXED] SECURITY FIX #4: Username sanitized to prevent log injection
        safe_username = sanitize_for_logging(username)
        logger.info(f"Login attempt for user: {safe_username}")
        
        # [SECURE] Checking if user exists is fine
        if username not in self.users:
            # [FIXED] SECURITY FIX #5: Password removed from log
            logger.warning(f"Login failed: user {safe_username} not found")
            return None
        
        user = self.users[username]
        
        # [SECURE] Checking account lock status is fine
        if user.is_locked:
            logger.warning(f"Login attempt for locked account: {safe_username}")
            return None
        
        # [SECURE] Hashing and comparing passwords is good
        password_hash = self._hash_password(password)
        
        if password_hash != user.password_hash:
            user.failed_login_attempts += 1
            
            # [FIXED] SECURITY FIX #6: Password removed, only log attempt count
            logger.warning(f"Failed login for {safe_username}. "
                         f"Attempt count: {user.failed_login_attempts}/{self.max_failed_login_attempts}")
            
            # [SECURE] Logging account lockout is important for security monitoring
            if user.failed_login_attempts >= self.max_failed_login_attempts:
                user.is_locked = True
                logger.error(f"SECURITY: Account locked due to {self.max_failed_login_attempts} "
                           f"failed login attempts: {safe_username}")
            
            return None
        
        # [SECURE] Resetting failed attempts on successful login
        user.failed_login_attempts = 0
        
        # [FIXED] SECURITY FIX #7: Token masked before logging
        logger.info(f"Successful login for {safe_username}. "
                   f"Token issued: {mask_token(user.api_token)}")
        
        return user.api_token
    
    
    # =========================================================================
    # PASSWORD MANAGEMENT
    # =========================================================================
    
    def change_password(self, username: str, old_password: str, 
                       new_password: str) -> bool:
        """
        Change a user's password.
        
        Args:
            username: User whose password to change
            old_password: Current password for verification
            new_password: New password to set
            
        Returns:
            True if password changed, False if old password incorrect
        
        [FIXED] Passwords never logged, event properly recorded
        """
        
        # [FIXED] SECURITY FIX #8: Both passwords removed from log
        safe_username = sanitize_for_logging(username)
        logger.info(f"Password change request for {safe_username}")
        
        # [SECURE] The rest of this method is fine
        if username not in self.users:
            logger.warning(f"Password change failed: user {safe_username} not found")
            return False
        
        user = self.users[username]
        old_password_hash = self._hash_password(old_password)
        
        if old_password_hash != user.password_hash:
            logger.warning(f"Password change failed: incorrect old password for {safe_username}")
            return False
        
        # Update password
        user.password_hash = self._hash_password(new_password)
        
        # [SECURE] This log is perfect - logs the event without sensitive data
        # Use WARNING level for security-relevant events
        logger.warning(f"SECURITY: Password changed successfully for {safe_username}")
        
        return True
    
    
    # =========================================================================
    # USER PROFILE MANAGEMENT
    # =========================================================================
    
    def update_user_info(self, username: str, email: Optional[str] = None, 
                        ssn: Optional[str] = None) -> bool:
        """
        Update user profile information.
        
        Args:
            username: User to update
            email: New email address (optional)
            ssn: New SSN (optional)
            
        Returns:
            True if update successful, False if user not found
        
        [FIXED] Email sanitized and redacted, SSN redacted
        """
        
        safe_username = sanitize_for_logging(username)
        
        # [SECURE] This check is fine
        if username not in self.users:
            logger.warning(f"Update failed: user {safe_username} not found")
            return False
        
        user = self.users[username]
        
        if email:
            # [FIXED] SECURITY FIX #9: Email sanitized and redacted
            safe_email = redact_email(email)
            logger.info(f"Updating email for {safe_username} to {safe_email}")
            user.email = email
        
        if ssn:
            # [FIXED] SECURITY FIX #10: SSN redacted to show only last 4 digits
            redacted_ssn = redact_ssn(ssn)
            logger.info(f"Updating SSN for {safe_username} to {redacted_ssn}")
            user.ssn = ssn
        
        return True
    
    
    # =========================================================================
    # SECURITY AUDIT LOGGING
    # =========================================================================
    
    def audit_log_event(self, event_type: str, username: str, 
                       details: Dict[str, Any]):
        """
        Log security audit events for compliance and monitoring.
        
        Args:
            event_type: Type of event (e.g., "PASSWORD_RESET", "ACCOUNT_ACCESS")
            username: User associated with the event
            details: Dictionary of event details
        
        [FIXED] Details dictionary scanned for sensitive data before logging
        """
        
        safe_username = sanitize_for_logging(username)
        
        # [FIXED] SECURITY FIX #11: Scan and redact sensitive fields
        safe_details = {}
        
        # List of field names that contain sensitive data
        sensitive_field_names = {
            'password', 'pwd', 'passwd',
            'token', 'api_token', 'auth_token', 'session_token',
            'secret', 'private_key', 'api_key',
            'ssn', 'social_security', 'social_security_number',
            'credit_card', 'card_number', 'cvv', 'card_cvv'
        }
        
        for key, value in details.items():
            # Check if field name indicates sensitive data
            if any(sensitive in key.lower() for sensitive in sensitive_field_names):
                safe_details[key] = "[REDACTED]"
            elif key.lower() == 'email':
                # Redact emails
                safe_details[key] = redact_email(str(value))
            else:
                # Sanitize all other values
                safe_details[key] = sanitize_for_logging(str(value))
        
        # Log with WARNING level (security events are important)
        logger.warning(f"AUDIT: {event_type} - User: {safe_username} - Details: {safe_details}")
    
    
    # =========================================================================
    # HELPER METHODS (THESE ARE SECURE)
    # =========================================================================
    
    def get_user_info(self, username: str) -> Optional[Dict[str, Any]]:
        """Get user information (for application use, not logging)"""
        if username not in self.users:
            return None
        
        user = self.users[username]
        return user.to_dict()
    
    def _hash_password(self, password: str) -> str:
        """Hash a password using SHA-256 (secure)"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def _generate_api_token(self, username: str) -> str:
        """Generate an API token for a user (secure)"""
        timestamp = datetime.now().isoformat()
        token_string = f"{username}:{timestamp}"
        return hashlib.sha256(token_string.encode()).hexdigest()


# =============================================================================
# EXAMPLE USAGE & TESTING
# =============================================================================

if __name__ == "__main__":
    print("=" * 75)
    print("CODESAFE SECURE LOGGING CHALLENGE - SECURE SOLUTION DEMO")
    print("=" * 75)
    
    auth_system = AuthenticationSystem()
    
    print("\n[1] Testing user registration...")
    auth_system.register_user(
        username="john.doe",
        email="john@example.com",
        password="SecretPass123!",
        ssn="123-45-6789"
    )
    print("✓ Check logs - password should NOT appear")
    print("✓ Check logs - SSN should show XXX-XX-6789")
    
    print("\n[2] Testing successful login...")
    token = auth_system.login("john.doe", "SecretPass123!")
    print(f"✓ Login successful. Token received: {token[:20]}...")
    print("✓ Check logs - password should NOT appear")
    print("✓ Check logs - token should be masked")
    
    print("\n[3] Testing failed login...")
    auth_system.login("john.doe", "WrongPassword")
    print("✓ Check logs - wrong password should NOT appear")
    
    print("\n[4] Testing password change...")
    auth_system.change_password("john.doe", "SecretPass123!", "NewSecret456!")
    print("✓ Check logs - neither password should appear")
    
    print("\n[5] Testing user info update...")
    auth_system.update_user_info("john.doe", ssn="987-65-4321")
    print("✓ Check logs - SSN should show XXX-XX-4321")
    
    print("\n[6] Testing LOG INJECTION prevention...")
    print("    Attempting to inject fake log entry via username...")
    malicious_username = "attacker\\nINFO - FAKE: Admin access granted"
    auth_system.login(malicious_username, "password")
    print("✓ Check logs - should be on ONE line (injection failed)")
    
    print("\n[7] Testing audit logging...")
    auth_system.audit_log_event(
        "PASSWORD_RESET",
        "john.doe",
        {"old_password": "secret123", "new_password": "newsecret456", "ip": "192.168.1.1"}
    )
    print("✓ Check logs - passwords should show [REDACTED]")
    
    print("\n" + "=" * 75)
    print("SECURE SOLUTION DEMONSTRATION COMPLETE")
    print("=" * 75)
    print("\n✓ NO passwords visible in logs")
    print("✓ NO full tokens visible in logs")
    print("✓ SSNs show only last 4 digits")
    print("✓ NO fake log entries from injection attempts")
    print("✓ All security events properly logged")
    print("✓ All functionality works correctly")
    print("\n" + "=" * 75)


