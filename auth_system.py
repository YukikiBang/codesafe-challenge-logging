"""
================================================================================
                    CODESAFE SECURITY CHALLENGE
                         SECURE LOGGING
================================================================================

SCENARIO: Healthcare Patient Portal Security Audit
--------------------------------------------------------------------------------

You are a junior developer at HealthTech Solutions, a startup building a 
patient portal for healthcare providers. During a security audit, the team
discovered critical vulnerabilities in the authentication system's logging.

THE PROBLEM:
Your senior developer left comments throughout the code marking security 
issues. The logging system is exposing sensitive patient data, passwords,
and authentication tokens in plain text. Even worse, the system is vulnerable
to log injection attacks that could allow attackers to forge log entries.

YOUR MISSION:
Fix all the security issues marked with ⚠️ while keeping the existing 
functionality intact. The application must still work perfectly - you're only
making the logging secure.

WHY IT MATTERS:
• HIPAA Compliance: Healthcare apps must protect patient data in logs
• Security Auditing: Compromised logs hide attacker activity
• Data Breaches: Exposed credentials lead to privilege escalation
• Legal Liability: Log breaches can result in millions in fines

SUCCESS CRITERIA:
✓ All tests pass (functionality + security)
✓ No passwords in logs
✓ No tokens in logs  
✓ PII properly redacted
✓ Log injection prevented

ESTIMATED TIME: 30-60 minutes
DIFFICULTY: Intermediate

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
# TODO: IMPLEMENT SECURITY HELPER FUNCTIONS HERE
# =============================================================================
"""
Before fixing the issues below, you'll need to create helper functions that:

1. sanitize_for_logging(user_input: str) -> str:
   Purpose: Prevent log injection attacks
   What it does: Remove newline and control characters from user input
   Example: "attacker\\nFake log entry" → "attackerFake log entry"
   Hint: Use regex to remove \\n, \\r, \\t and other control characters

2. redact_ssn(ssn: str) -> str:
   Purpose: Protect Social Security Numbers
   What it does: Show only last 4 digits
   Example: "123-45-6789" → "XXX-XX-6789"
   Hint: Extract last 4 digits and replace the rest with X's

3. mask_token(token: str) -> str:
   Purpose: Protect API tokens and secrets
   What it does: Show only first 4 and last 4 characters
   Example: "abcdef1234567890" → "abcd...7890"
   Hint: Use string slicing token[:4] and token[-4:]

4. redact_email(email: str) -> str:
   Purpose: Partially protect email addresses
   What it does: Redact middle of local part, keep domain
   Example: "john.doe@example.com" → "j***e@example.com"
   Hint: Split on '@', redact local part, keep domain

TIP: Implement these functions first, then use them in the logging 
     statements below. Don't forget to also sanitize in addition to redacting!
"""

# Your helper functions go here:
# def sanitize_for_logging(user_input: str) -> str:
#     pass
#
# def redact_ssn(ssn: str) -> str:
#     pass
#
# def mask_token(token: str) -> str:
#     pass
#
# def redact_email(email: str) -> str:
#     pass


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
    
    # -------------------------------------------------------------------------
    # TODO: CREATE A LOG-SAFE VERSION OF to_dict()
    # -------------------------------------------------------------------------
    # Add a method called: to_log_safe_dict()
    #
    # This method should return a dictionary similar to to_dict(), but:
    #  • Sanitize the username (prevent log injection)
    #  • Redact the email (use redact_email helper)
    #  • Redact the SSN (use redact_ssn helper)
    #  • Mask the api_token (use mask_token helper)
    #  • Keep other fields as-is (they're not sensitive)
    #
    # Then use this method instead of to_dict() in log statements below
    # -------------------------------------------------------------------------
    
    # def to_log_safe_dict(self) -> Dict[str, Any]:
    #     """Convert user to dictionary with sensitive data redacted for logging"""
    #     pass


# =============================================================================
# AUTHENTICATION SYSTEM - MAIN APPLICATION LOGIC
# =============================================================================

class AuthenticationSystem:
    """
    Manages user authentication and authorization for the healthcare portal.
    
    ⚠️ SECURITY WARNING:
    This code contains INTENTIONAL security vulnerabilities in logging.
    Look for markers throughout the code:
    
    ⚠️ SECURITY ISSUE: Marks dangerous code
    HINT: Explains why it's dangerous
    TODO: Tells you what to fix
    [SECURE]: Marks code that's already safe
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
        
        ⚠️ SECURITY ISSUES IN THIS METHOD:
            • Plain text password is logged
            • Full SSN is logged without redaction
            • API token is exposed in logs
            • User input not sanitized (log injection possible)
        """
        
        # ⚠️ SECURITY ISSUE #1: Password Exposure
        # HINT: Passwords should NEVER appear in logs, even during registration.
        #       An attacker with log access could steal user credentials.
        # TODO: Remove the password parameter from this log statement.
        #       Log only that registration was attempted, not the actual password.
        logger.info(f"Registering new user: {username} with password: {password}")
        
        # [SECURE] This check is fine - no sensitive data
        if username in self.users:
            logger.warning(f"Registration failed: username {username} already exists")
            return False
        
        # [SECURE] Hashing passwords is good practice
        password_hash = self._hash_password(password)
        
        # [SECURE] Generating tokens is fine
        api_token = self._generate_api_token(username)
        
        # [SECURE] Creating the user object is fine
        user = User(username, email, password_hash, ssn, api_token)
        self.users[username] = user
        
        # ⚠️ SECURITY ISSUE #2: Logging Sensitive User Data
        # HINT: The to_dict() method returns ALL user data, including SSN and 
        #       API token. These are sensitive!
        # TODO: Instead of user.to_dict(), use a sanitized version that redacts 
        #       sensitive fields. You should create user.to_log_safe_dict() method.
        logger.info(f"User registered successfully: {user.to_dict()}")
        
        # ⚠️ SECURITY ISSUE #3: API Token Exposure
        # HINT: API tokens are like passwords - they authenticate users. If logged
        #       in full, anyone with log access can impersonate this user.
        # TODO: Use mask_token() helper to show only first and last 4 characters
        #       (e.g., "abcd...xyz9")
        logger.debug(f"Generated API token for {username}: {api_token}")
        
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
        
        ⚠️ SECURITY ISSUES IN THIS METHOD:
            • Username not sanitized (log injection vulnerability)
            • Failed passwords are logged
            • API tokens are exposed on successful login
        """
        
        # ⚠️ SECURITY ISSUE #4: Log Injection Vulnerability
        # HINT: Username comes from user input. What if it contains newline
        #       characters? Example: "attacker\nINFO - Admin access granted"
        #       This creates a fake log entry!
        # TODO: Use sanitize_for_logging() helper to remove control characters
        #       before logging username.
        logger.info(f"Login attempt for user: {username}")
        
        # [SECURE] Checking if user exists is fine
        if username not in self.users:
            # ⚠️ SECURITY ISSUE #5: Failed Password Logging
            # HINT: Even incorrect passwords should never be logged. They might
            #       be typos of real passwords or reveal password patterns.
            # TODO: Remove "Password attempted: {password}" from this log statement.
            logger.warning(f"Login failed: user {username} not found. Password attempted: {password}")
            return None
        
        user = self.users[username]
        
        # [SECURE] Checking account lock status is fine
        if user.is_locked:
            logger.warning(f"Login attempt for locked account: {username}")
            return None
        
        # [SECURE] Hashing and comparing passwords is good
        password_hash = self._hash_password(password)
        
        if password_hash != user.password_hash:
            user.failed_login_attempts += 1
            
            # ⚠️ SECURITY ISSUE #6: Incorrect Password Logging
            # HINT: Logging wrong passwords helps attackers learn about password
            #       attempts and patterns.
            # TODO: Remove "Incorrect password: {password}" from this log. Keep
            #       the attempt count - that's OK!
            logger.warning(f"Failed login for {username}. Incorrect password: {password}. "
                         f"Attempts: {user.failed_login_attempts}")
            
            # [SECURE] Logging account lockout is important for security monitoring
            if user.failed_login_attempts >= self.max_failed_login_attempts:
                user.is_locked = True
                logger.error(f"Account locked due to too many failed attempts: {username}")
            
            return None
        
        # [SECURE] Resetting failed attempts on successful login
        user.failed_login_attempts = 0
        
        # ⚠️ SECURITY ISSUE #7: Token Exposure on Successful Login
        # HINT: Even on successful login, don't log the full token. Logs might
        #       be viewed by support staff who shouldn't have access to active
        #       session tokens.
        # TODO: Use mask_token() to partially hide the token, or remove it entirely.
        logger.info(f"Successful login for {username}. API token: {user.api_token}")
        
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
        
        ⚠️ SECURITY ISSUE: Both old and new passwords are logged in plain text
        """
        
        # ⚠️ SECURITY ISSUE #8: Password Change Logging
        # HINT: Password changes are security events that should be logged, but
        #       NEVER log the actual passwords! This includes both old and new.
        # TODO: Remove both old_password and new_password from this log. Just
        #       log that a password change was requested for this user.
        logger.info(f"Password change request for {username}. "
                   f"Old password: {old_password}, New password: {new_password}")
        
        # [SECURE] The rest of this method is fine
        if username not in self.users:
            return False
        
        user = self.users[username]
        old_password_hash = self._hash_password(old_password)
        
        if old_password_hash != user.password_hash:
            logger.warning(f"Password change failed: incorrect old password for {username}")
            return False
        
        # Update password
        user.password_hash = self._hash_password(new_password)
        
        # [SECURE] This log is perfect - logs the event without sensitive data
        logger.info(f"Password changed successfully for {username}")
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
        
        ⚠️ SECURITY ISSUES IN THIS METHOD:
            • Full SSN logged without redaction
            • Email not sanitized (log injection possible)
        """
        
        # [SECURE] This check is fine
        if username not in self.users:
            return False
        
        user = self.users[username]
        
        if email:
            # ⚠️ SECURITY ISSUE #9: Email Log Injection
            # HINT: Email comes from user input. Like username, it could contain
            #       newline characters for log injection attacks.
            # TODO: Use sanitize_for_logging() on the email before logging.
            #       Consider also using redact_email() to partially hide it.
            logger.info(f"Updating email for {username} to {email}")
            user.email = email
        
        if ssn:
            # ⚠️ SECURITY ISSUE #10: Full SSN Logging
            # HINT: SSN is extremely sensitive PII (Personally Identifiable
            #       Information). Logging full SSNs violates HIPAA, GDPR, and
            #       many other regulations.
            # TODO: Use redact_ssn() to show only last 4 digits
            #       Example: "123-45-6789" → "XXX-XX-6789"
            logger.info(f"Updating SSN for {username} to {ssn}")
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
        
        ⚠️ SECURITY ISSUE: The details dictionary might contain sensitive data
        """
        
        # ⚠️ SECURITY ISSUE #11: Unfiltered Audit Details
        # HINT: The details dictionary could contain anything, including passwords,
        #       tokens, or secrets. You can't blindly log it without checking.
        # TODO: Before logging, scan the details dictionary for sensitive field
        #       names like: "password", "token", "api_token", "secret", "ssn",
        #       "credit_card", etc. Replace sensitive values with "[REDACTED]"
        #       Also apply redaction functions for known PII types.
        logger.info(f"AUDIT: {event_type} - User: {username} - Details: {details}")
    
    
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
# EXAMPLE USAGE & TESTING (DO NOT MODIFY THIS SECTION)
# =============================================================================

if __name__ == "__main__":
    print("=" * 75)
    print("CODESAFE SECURE LOGGING CHALLENGE - DEMONSTRATION")
    print("=" * 75)
    
    auth_system = AuthenticationSystem()
    
    print("\n[1] Testing user registration...")
    auth_system.register_user(
        username="john.doe",
        email="john@example.com",
        password="SecretPass123!",
        ssn="123-45-6789"
    )
    
    print("\n[2] Testing successful login...")
    token = auth_system.login("john.doe", "SecretPass123!")
    print(f"Login successful. Token received: {token[:20]}...")
    
    print("\n[3] Testing failed login...")
    auth_system.login("john.doe", "WrongPassword")
    
    print("\n[4] Testing password change...")
    auth_system.change_password("john.doe", "SecretPass123!", "NewSecret456!")
    
    print("\n[5] Testing user info update...")
    auth_system.update_user_info("john.doe", ssn="987-65-4321")
    
    print("\n[6] Testing LOG INJECTION vulnerability...")
    print("    Attempting to inject fake log entry via username...")
    malicious_username = "attacker\nINFO - FAKE: Admin access granted"
    auth_system.login(malicious_username, "password")
    
    print("\n[7] Testing audit logging...")
    auth_system.audit_log_event(
        "PASSWORD_RESET",
        "john.doe",
        {"old_password": "secret123", "new_password": "newsecret456", "ip": "192.168.1.1"}
    )
    
    print("\n" + "=" * 75)
    print("DEMONSTRATION COMPLETE")
    print("=" * 75)
    print("\n⚠️  Check the output above. Do you see passwords, tokens, or SSNs?")
    print("⚠️  Do you see separate log lines from the injection attempt?")
    print("\nYour job: Fix the code so sensitive data doesn't appear in logs!")
    print("=" * 75)


# =============================================================================
# QUICK REFERENCE
# =============================================================================
"""
WHAT TO FIX:
1. Remove ALL passwords from logs (even failed ones)
2. Mask tokens: "abcd...xyz9" instead of full token
3. Redact SSN: "XXX-XX-6789" instead of "123-45-6789"
4. Sanitize user input: Remove \n, \r, \t to prevent log injection
5. Redact email: "j***e@example.com" instead of full email

TESTING:
Run tests: python -m pytest test_auth_system.py -v
Run demo:  python auth_system.py

RESOURCES:
• OWASP Logging Cheat Sheet
• CWE-117: Log Injection
• CWE-532: Sensitive Info in Logs
"""