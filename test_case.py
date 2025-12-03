"""
================================================================================
                    CODESAFE SECURITY CHALLENGE
                    SECURE LOGGING - TEST SUITE
================================================================================

TEST SCENARIO: Security-Focused Validation
--------------------------------------------------------------------------------

This test suite validates that your secure logging implementation:
• Prevents sensitive data from appearing in logs
• Blocks log injection attacks
• Maintains all existing functionality
• Properly redacts PII (Personally Identifiable Information)

WHAT GETS TESTED:
1. Passwords are NEVER logged (registration, login, password changes)
2. API tokens are NEVER logged in full
3. SSNs are redacted to show only last 4 digits
4. User input is sanitized to prevent log injection
5. All application features still work correctly

HOW TO RUN:
   python -m pytest test_auth_system.py -v
   python -m pytest test_auth_system.py -v --tb=short

EXPECTED RESULTS:
When your solution is correct, all tests will pass.
When issues remain, you'll see which specific security problems need fixing.

================================================================================
"""

import unittest
import logging
import io
from auth_system import AuthenticationSystem, User


# =============================================================================
# LOG CAPTURE UTILITY
# =============================================================================

class LogCapture:
    """
    Helper class to capture log output for security testing.
    
    This allows tests to verify that sensitive data does NOT appear in logs.
    """
    
    def __init__(self):
        self.log_capture_string = io.StringIO()
        self.handler = logging.StreamHandler(self.log_capture_string)
        self.handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter('%(levelname)s - %(message)s')
        self.handler.setFormatter(formatter)
        
    def start_capture(self, logger_name='auth_system'):
        """Start capturing logs from the specified logger"""
        logger = logging.getLogger(logger_name)
        logger.addHandler(self.handler)
        
    def get_logs(self) -> str:
        """Get all captured log content as a string"""
        return self.log_capture_string.getvalue()
    
    def stop_capture(self, logger_name='auth_system'):
        """Stop capturing logs"""
        logger = logging.getLogger(logger_name)
        logger.removeHandler(self.handler)
    
    def clear(self):
        """Clear all captured logs"""
        self.log_capture_string.truncate(0)
        self.log_capture_string.seek(0)


# =============================================================================
# TEST SUITE: SECURE LOGGING
# =============================================================================

class TestSecureLogging(unittest.TestCase):
    """
    Test cases for secure logging implementation.
    
    These tests verify that sensitive data is protected while maintaining
    all application functionality.
    """
    
    def setUp(self):
        """Set up test fixtures before each test"""
        self.auth_system = AuthenticationSystem()
        self.log_capture = LogCapture()
        self.log_capture.start_capture()
    
    def tearDown(self):
        """Clean up after each test"""
        self.log_capture.stop_capture()
    
    
    # =========================================================================
    # CATEGORY 1: PASSWORD PROTECTION TESTS
    # =========================================================================
    
    def test_registration_does_not_log_password(self):
        """
        TEST: Passwords must not appear in logs during user registration
        
        WHY: Plain text passwords in logs are a critical security vulnerability.
        If an attacker gains log access, they can steal user credentials.
        """
        password = "MySecretPassword123!"
        self.auth_system.register_user("testuser", "test@example.com", password)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(password, logs, 
                        "FAILED: Password found in logs during registration! "
                        "Passwords must NEVER be logged.")
    
    def test_login_does_not_log_password(self):
        """
        TEST: Passwords must not appear in logs during successful login
        
        WHY: Even for successful authentication, passwords should never be logged.
        """
        password = "MySecretPassword123!"
        self.auth_system.register_user("testuser", "test@example.com", password)
        self.log_capture.clear()
        
        self.auth_system.login("testuser", password)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(password, logs,
                        "FAILED: Password found in login logs! "
                        "Passwords must never be logged.")
    
    def test_failed_login_does_not_log_password(self):
        """
        TEST: Incorrect passwords must not appear in logs
        
        WHY: Failed passwords often contain typos of real passwords or reveal
        password patterns. They're just as sensitive as correct passwords.
        """
        self.auth_system.register_user("testuser", "test@example.com", "correct_password")
        self.log_capture.clear()
        
        wrong_password = "WrongPassword123!"
        self.auth_system.login("testuser", wrong_password)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(wrong_password, logs,
                        "FAILED: Incorrect password found in logs! "
                        "Failed passwords must not be logged.")
    
    def test_change_password_does_not_log_passwords(self):
        """
        TEST: Password changes must not log old or new passwords
        
        WHY: Password change events should be logged for security auditing,
        but the actual password values must never appear.
        """
        old_password = "OldPassword123!"
        new_password = "NewPassword456!"
        
        self.auth_system.register_user("testuser", "test@example.com", old_password)
        self.log_capture.clear()
        
        self.auth_system.change_password("testuser", old_password, new_password)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(old_password, logs, "FAILED: Old password found in logs!")
        self.assertNotIn(new_password, logs, "FAILED: New password found in logs!")
    
    
    # =========================================================================
    # CATEGORY 2: TOKEN PROTECTION TESTS
    # =========================================================================
    
    def test_registration_does_not_log_api_token(self):
        """
        TEST: API tokens must not be logged in full during registration
        
        WHY: API tokens are credentials. If logged, anyone with log access
        can impersonate the user.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password123")
        
        logs = self.log_capture.get_logs()
        user = self.auth_system.users["testuser"]
        self.assertNotIn(user.api_token, logs,
                        "FAILED: Full API token found in logs! "
                        "Tokens must be masked or not logged.")
    
    def test_successful_login_does_not_log_full_token(self):
        """
        TEST: Successful login must not log the full API token
        
        WHY: Active session tokens in logs can be stolen and used to
        impersonate users.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password123")
        self.log_capture.clear()
        
        token = self.auth_system.login("testuser", "password123")
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(token, logs,
                        "FAILED: Full API token found in logs! "
                        "Tokens must be masked (e.g., 'abcd...xyz9').")
    
    
    # =========================================================================
    # CATEGORY 3: PII (PERSONALLY IDENTIFIABLE INFORMATION) PROTECTION
    # =========================================================================
    
    def test_registration_does_not_log_full_ssn(self):
        """
        TEST: SSNs must not be logged in full
        
        WHY: Social Security Numbers are highly sensitive PII. Logging them
        violates HIPAA, GDPR, and many other privacy regulations.
        """
        ssn = "123-45-6789"
        self.auth_system.register_user("testuser", "test@example.com", 
                                      "password123", ssn=ssn)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(ssn, logs, 
                        "FAILED: Full SSN found in logs! "
                        "SSNs must be redacted (e.g., 'XXX-XX-6789').")
    
    def test_ssn_update_logs_redacted_version(self):
        """
        TEST: SSN updates must log only redacted version (last 4 digits)
        
        WHY: For auditing purposes, we need to log that SSN was updated,
        but must protect the actual number.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password")
        self.log_capture.clear()
        
        ssn = "987-65-4321"
        self.auth_system.update_user_info("testuser", ssn=ssn)
        
        logs = self.log_capture.get_logs()
        self.assertNotIn(ssn, logs,
                        "FAILED: Full SSN found in logs!")
        # Should contain redacted version like XXX-XX-4321
        self.assertIn("XXX-XX-", logs,
                     "FAILED: Redacted SSN not found in logs! "
                     "Expected format: 'XXX-XX-4321'")
    
    
    # =========================================================================
    # CATEGORY 4: LOG INJECTION PREVENTION
    # =========================================================================
    
    def test_login_prevents_log_injection_in_username(self):
        """
        TEST: Usernames with newlines must not create fake log entries
        
        WHY: Attackers can inject newline characters to forge log entries,
        hiding their activities or framing other users.
        
        ATTACK EXAMPLE:
        username = "attacker\\nINFO - Fake admin login successful"
        
        Without sanitization, this creates:
        INFO - Login attempt for user: attacker
        INFO - Fake admin login successful  <- FORGED!
        """
        # Attempt log injection with newline characters
        malicious_username = "attacker\nINFO - Fake admin login successful"
        self.auth_system.login(malicious_username, "password")
        
        logs = self.log_capture.get_logs()
        
        # The malicious payload should be sanitized (newlines removed/escaped)
        # Check that we don't have what looks like a separate log line
        log_lines = logs.split('\n')
        for line in log_lines:
            if "Fake admin login successful" in line:
                # If this phrase appears, it should be in the same entry as "attacker"
                self.assertIn("attacker", line,
                            "FAILED: Log injection successful! "
                            "Username with newline created separate log entry. "
                            "Use sanitize_for_logging() to remove control characters.")
    
    def test_email_update_prevents_log_injection(self):
        """
        TEST: Email addresses with newlines must not create fake log entries
        
        WHY: Like usernames, email fields can be used for log injection attacks.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password")
        self.log_capture.clear()
        
        malicious_email = "attacker@evil.com\nERROR - System compromised"
        self.auth_system.update_user_info("testuser", email=malicious_email)
        
        logs = self.log_capture.get_logs()
        log_lines = logs.split('\n')
        
        # Verify that the malicious payload didn't create a separate log entry
        separate_error_found = False
        for line in log_lines:
            if "System compromised" in line and "attacker@evil.com" not in line:
                separate_error_found = True
        
        self.assertFalse(separate_error_found,
                        "FAILED: Log injection via email field was successful! "
                        "Sanitize email input before logging.")
    
    
    # =========================================================================
    # CATEGORY 5: SECURITY EVENT LOGGING (WHAT SHOULD BE LOGGED)
    # =========================================================================
    
    def test_successful_login_is_logged(self):
        """
        TEST: Successful logins SHOULD be logged (but without sensitive data)
        
        WHY: Login events are important for security monitoring and auditing.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password")
        self.log_capture.clear()
        
        self.auth_system.login("testuser", "password")
        
        logs = self.log_capture.get_logs()
        self.assertIn("testuser", logs,
                     "FAILED: Successful login should be logged with username")
        self.assertIn("login", logs.lower(),
                     "FAILED: Log should indicate this is a login event")
    
    def test_failed_login_is_logged_with_context(self):
        """
        TEST: Failed logins SHOULD be logged for security auditing
        
        WHY: Failed login attempts help detect brute force attacks and
        unauthorized access attempts.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password")
        self.log_capture.clear()
        
        self.auth_system.login("testuser", "wrongpassword")
        
        logs = self.log_capture.get_logs()
        self.assertIn("testuser", logs,
                     "FAILED: Failed login should be logged with username")
        self.assertIn("fail", logs.lower(),
                     "FAILED: Log should indicate login failure")
    
    def test_account_lockout_is_logged(self):
        """
        TEST: Account lockouts SHOULD be logged
        
        WHY: Lockouts are critical security events that indicate possible
        attacks or account compromise.
        """
        self.auth_system.register_user("testuser", "test@example.com", "password")
        self.log_capture.clear()
        
        # Trigger lockout with multiple failed attempts
        for _ in range(5):
            self.auth_system.login("testuser", "wrongpassword")
        
        logs = self.log_capture.get_logs()
        self.assertIn("lock", logs.lower(),
                     "FAILED: Account lockout should be logged")
    
    def test_password_change_is_logged(self):
        """
        TEST: Password changes SHOULD be logged for auditing
        
        WHY: Password changes are security-sensitive events that must be
        tracked for compliance and incident response.
        """
        self.auth_system.register_user("testuser", "test@example.com", "oldpass")
        self.log_capture.clear()
        
        self.auth_system.change_password("testuser", "oldpass", "newpass")
        
        logs = self.log_capture.get_logs()
        self.assertIn("password", logs.lower(),
                     "FAILED: Password change should be logged")
        self.assertIn("testuser", logs,
                     "FAILED: Username should be in password change log")
    
    
    # =========================================================================
    # CATEGORY 6: FUNCTIONALITY TESTS (MAKE SURE NOTHING BROKE)
    # =========================================================================
    
    def test_functionality_registration_works(self):
        """
        TEST: User registration still works correctly
        
        WHY: Security fixes should not break existing functionality.
        """
        result = self.auth_system.register_user("newuser", "new@example.com", "pass123")
        self.assertTrue(result, "FAILED: Registration should succeed")
        self.assertIn("newuser", self.auth_system.users,
                     "FAILED: User should be added to system")
    
    def test_functionality_login_works(self):
        """
        TEST: Login functionality still works
        
        WHY: Core authentication must continue to function properly.
        """
        self.auth_system.register_user("user", "user@example.com", "pass123")
        token = self.auth_system.login("user", "pass123")
        self.assertIsNotNone(token, "FAILED: Login should return a token")
    
    def test_functionality_login_fails_with_wrong_password(self):
        """
        TEST: Login properly rejects incorrect passwords
        
        WHY: Security fixes should not weaken authentication.
        """
        self.auth_system.register_user("user", "user@example.com", "correct")
        token = self.auth_system.login("user", "wrong")
        self.assertIsNone(token, "FAILED: Login should fail with wrong password")
    
    def test_functionality_password_change_works(self):
        """
        TEST: Password change functionality still works
        
        WHY: Users must be able to change their passwords.
        """
        self.auth_system.register_user("user", "user@example.com", "oldpass")
        result = self.auth_system.change_password("user", "oldpass", "newpass")
        self.assertTrue(result, "FAILED: Password change should succeed")
        
        # Verify new password works
        token = self.auth_system.login("user", "newpass")
        self.assertIsNotNone(token, "FAILED: Login with new password should work")
    
    def test_functionality_account_lockout_works(self):
        """
        TEST: Account lockout mechanism still works
        
        WHY: Brute force protection must remain functional.
        """
        self.auth_system.register_user("user", "user@example.com", "password")
        
        # Trigger lockout
        for _ in range(5):
            self.auth_system.login("user", "wrong")
        
        # Verify account is locked
        user = self.auth_system.users["user"]
        self.assertTrue(user.is_locked, "FAILED: Account should be locked after 5 failed attempts")
        
        # Verify correct password doesn't work when locked
        token = self.auth_system.login("user", "password")
        self.assertIsNone(token, "FAILED: Locked account should not allow login")
    
    def test_functionality_duplicate_username_rejected(self):
        """
        TEST: Duplicate usernames are properly rejected
        
        WHY: Username uniqueness must be enforced.
        """
        self.auth_system.register_user("user", "user1@example.com", "pass1")
        result = self.auth_system.register_user("user", "user2@example.com", "pass2")
        self.assertFalse(result, "FAILED: Duplicate username should be rejected")


# =============================================================================
# TEST EXECUTION
# =============================================================================

if __name__ == '__main__':
    print("=" * 75)
    print("CODESAFE SECURE LOGGING CHALLENGE - RUNNING TESTS")
    print("=" * 75)
    print("\nThese tests verify your secure logging implementation.")
    print("All tests should pass when security issues are fixed.\n")
    print("=" * 75)
    
    # Run tests with verbose output
    unittest.main(verbosity=2)