from django.db import models
from django.utils import timezone
from accounts.models import User


class TwoFactorAuth(models.Model):
    """Main two-factor authentication model - One record per user"""
    
    METHOD_CHOICES = [
        ('email', 'Email'),
        ('sms', 'SMS'),
        ('authenticator', 'Authenticator App'),
    ]
    
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='two_factor_auth')
    # Email verification
    email_token = models.CharField(max_length=255, blank=True, null=True)
    email_token_created_at = models.DateTimeField(blank=True, null=True)
    is_email_verified = models.BooleanField(default=False)
    
    # Phone verification
    phone_number = models.CharField(max_length=17, blank=True, null=True)
    is_phone_verified = models.BooleanField(default=False)
    
    # Authenticator app (TOTP)
    secret = models.CharField(max_length=32, blank=True, null=True)
    is_authenticator_verified = models.BooleanField(default=False)
    
    # Two-factor settings
    is_enabled = models.BooleanField(default=False)
    default_method = models.CharField(
        max_length=20, 
        choices=METHOD_CHOICES, 
        default='email'
    )
    
    # Pending OTP (for current login session)
    pending_otp = models.CharField(max_length=6, blank=True, null=True)
    pending_method = models.CharField(
        max_length=20, 
        choices=METHOD_CHOICES, 
        blank=True, 
        null=True
    )
    pending_otp_created_at = models.DateTimeField(blank=True, null=True)
    pending_otp_expires_at = models.DateTimeField(blank=True, null=True)
    
    # OTP tracking
    first_otp_sent = models.DateTimeField(blank=True, null=True)
    last_otp_sent = models.DateTimeField(blank=True, null=True)
    
    # Timestamps
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        db_table = 'two_factor_auth'
        verbose_name = 'Two Factor Authentication'
        verbose_name_plural = 'Two Factor Authentication'
    
    def __str__(self):
        return f"{self.user.email} - 2FA"
    
    def is_pending_otp_valid(self):
        """Check if pending OTP is still valid"""
        if not self.pending_otp or not self.pending_otp_expires_at:
            return False
        return timezone.now() < self.pending_otp_expires_at


class OTPLog(models.Model):
    """Log all OTP generation and verification attempts"""
    
    STATUS_CHOICES = [
        ('generated', 'Generated'),
        ('sent', 'Sent'),
        ('verified', 'Verified'),
        ('failed', 'Failed'),
        ('expired', 'Expired'),
    ]
    
    METHOD_CHOICES = [
        ('email', 'Email'),
        ('sms', 'SMS'),
        ('authenticator', 'Authenticator App'),
    ]
    
    two_factor = models.ForeignKey(
        TwoFactorAuth,
        on_delete=models.CASCADE,
        related_name='otp_logs'
    )
    
    # OTP details
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name='otp_logs')
    otp_code = models.CharField(max_length=6)
    method = models.CharField(max_length=20, choices=METHOD_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='generated')
    
    # Attempt tracking
    attempt_count = models.IntegerField(default=0)
    max_attempts = models.IntegerField(default=3)
    
    # Request details
    ip_address = models.GenericIPAddressField()
    user_agent = models.TextField(blank=True)
    
    # Timing
    generated_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(blank=True, null=True)
    verified_at = models.DateTimeField(blank=True, null=True)
    expires_at = models.DateTimeField()
    
    # Additional info
    failure_reason = models.CharField(max_length=255, blank=True)
    
    class Meta:
        db_table = 'otp_logs'
        ordering = ['-generated_at']
        indexes = [
            models.Index(fields=['two_factor', '-generated_at']),
            models.Index(fields=['status', '-generated_at']),
        ]
    
    def __str__(self):
        return f"{self.two_factor.user.email} - {self.method} - {self.status}"
    
    def is_expired(self):
        return timezone.now() > self.expires_at
    
    def can_attempt(self):
        """Check if more attempts are allowed"""
        return self.attempt_count < self.max_attempts and not self.is_expired()