from django.contrib import admin
from multifactorauthentication.models import *

@admin.register(TwoFactorAuth)
class TwoFactorAuthAdmin(admin.ModelAdmin):
    list_display = ['user', 'is_enabled']
    list_filter = ['default_method', 'is_enabled']
    search_fields = ['user__email']

@admin.register(OTPLog)
class OTPLogAdmin(admin.ModelAdmin):
    list_display = ['user', 'otp_code', 'method', 'status', 'generated_at']
    list_filter = ['method', 'status']
    search_fields = ['user__email']
