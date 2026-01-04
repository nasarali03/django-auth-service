from django.contrib import admin
from .models import User, Role, UserRole, RefreshToken, EmailVerificationToken, PasswordResetToken, MFABackupCode, LoginHistory, LoginOTP

@admin.register(User)
class UserAdmin(admin.ModelAdmin):
    list_display = ['username','email','is_active','is_staff','is_superuser']
    list_filter = ['is_active','is_staff','is_superuser']
    search_fields = ['username','email']

@admin.register(Role)
class RoleAdmin(admin.ModelAdmin):
    list_display = ['name', 'description', 'permissions']
    list_filter = ['name', 'created_at', 'updated_at']
    search_fields = ['permissions']

@admin.register(UserRole)
class UserRoleAdmin(admin.ModelAdmin):
    list_display = ['user', 'role', 'assigned_at', 'assigned_by']
    list_filter = ['user', 'role', 'assigned_at', 'assigned_by']
    search_fields = ['user', 'role']
    
@admin.register(RefreshToken)
class RefreshTokenAdmin(admin.ModelAdmin):
    list_display = ['user', 'token', 'device_name', 'device_type', 'ip_address', 'user_agent', 'is_active', 'expires_at', 'created_at', 'last_used_at']
    list_filter = ['user', 'device_name', 'device_type', 'ip_address', 'user_agent', 'is_active', 'expires_at', 'created_at', 'last_used_at']
    search_fields = ['user', 'token', 'device_name', 'device_type', 'ip_address', 'user_agent']
    
@admin.register(EmailVerificationToken)
class EmailVerificationTokenAdmin(admin.ModelAdmin):
    list_display = ['user', 'token', 'is_used', 'expires_at', 'created_at', 'verified_at']
    list_filter = ['user', 'is_used', 'expires_at', 'created_at', 'verified_at']
    search_fields = ['user', 'token']
    
@admin.register(PasswordResetToken)
class PasswordResetTokenAdmin(admin.ModelAdmin):
    list_display = ['user', 'token', 'is_used', 'expires_at', 'created_at', 'used_at']
    list_filter = ['user', 'is_used', 'expires_at', 'created_at', 'used_at']
    search_fields = ['user', 'token']
    
@admin.register(MFABackupCode)
class MFABackupCodeAdmin(admin.ModelAdmin):
    list_display = ['user', 'code', 'is_used', 'created_at', 'used_at']
    list_filter = ['user', 'is_used', 'created_at', 'used_at']
    search_fields = ['user', 'code']
    
@admin.register(LoginHistory)
class LoginHistoryAdmin(admin.ModelAdmin):
    list_display = ['user', 'email', 'success', 'failure_reason', 'ip_address', 'user_agent', 'country', 'city', 'created_at']
    list_filter = ['user', 'success', 'failure_reason', 'ip_address', 'user_agent', 'country', 'city', 'created_at']
    search_fields = ['user', 'email', 'ip_address', 'user_agent', 'country', 'city']

@admin.register(LoginOTP)
class LoginOTPAdmin(admin.ModelAdmin):
    list_display = ['user', 'otp_code', 'otp_type', 'is_used', 'is_verified', 'attempt_count', 'max_attempts', 'ip_address', 'user_agent', 'expires_at', 'created_at', 'verified_at']
    list_filter = ['user', 'otp_type', 'is_used', 'is_verified', 'attempt_count', 'max_attempts', 'ip_address', 'user_agent', 'expires_at', 'created_at', 'verified_at']
    search_fields = ['user', 'otp_code', 'ip_address', 'user_agent']