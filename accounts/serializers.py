from rest_framework import serializers
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from .models import (
    User, Role, UserRole, RefreshToken, 
    EmailVerificationToken, PasswordResetToken, 
    MFABackupCode, LoginHistory
)


# ============================================
# USER SERIALIZERS
# ============================================

class UserRegistrationSerializer(serializers.Serializer):
    """Serializer for user registration - validation only"""
    
    email = serializers.EmailField(required=True)
    username = serializers.CharField(required=False, allow_blank=True, max_length=150)
    first_name = serializers.CharField(required=True, max_length=150)
    last_name = serializers.CharField(required=True, max_length=150)
    phone_number = serializers.CharField(required=False, allow_blank=True, max_length=17)
    password = serializers.CharField(write_only=True, required=True, style={'input_type': 'password'})
    password_confirm = serializers.CharField(write_only=True, required=True, style={'input_type': 'password'})
    
    def validate_email(self, value):
        """Validate email uniqueness"""
        if User.objects.filter(email=value.lower()).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return value.lower()
    
    def validate_username(self, value):
        """Validate username if provided"""
        if value and User.objects.filter(username=value).exists():
            raise serializers.ValidationError("This username is already taken.")
        return value
    
    def validate_phone_number(self, value):
        """Validate phone number format"""
        if value:
            import re
            phone_regex = r'^\+?1?\d{9,15}$'
            if not re.match(phone_regex, value):
                raise serializers.ValidationError(
                    "Phone number must be in format: '+999999999'. Up to 15 digits allowed."
                )
        return value
    
    def validate(self, attrs):
        """Validate password match and strength"""
        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError({
                "password_confirm": "Passwords do not match."
            })
        
        # Validate password strength
        try:
            validate_password(attrs['password'])
        except ValidationError as e:
            raise serializers.ValidationError({"password": list(e.messages)})
        
        return attrs


class UserLoginSerializer(serializers.Serializer):
    """Serializer for user login - validation only"""
    
    email = serializers.EmailField(required=True)
    password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    device_name = serializers.CharField(required=False, allow_blank=True)
    device_type = serializers.CharField(required=False, allow_blank=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()

class VerifyLoginOTPSerializer(serializers.Serializer):
    """Serializer for verifying login OTP - validation only"""
    
    email = serializers.EmailField(required=True)
    otp_code = serializers.CharField(required=True, min_length=6, max_length=6)
    device_name = serializers.CharField(required=False, allow_blank=True)
    device_type = serializers.CharField(required=False, allow_blank=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()
    
    def validate_otp_code(self, value):
        """Validate OTP is numeric"""
        if not value.isdigit():
            raise serializers.ValidationError("OTP must be 6 digits.")
        return value


class ResendLoginOTPSerializer(serializers.Serializer):
    """Serializer for resending login OTP - validation only"""
    
    email = serializers.EmailField(required=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()


class UserSerializer(serializers.ModelSerializer):
    """Serializer for user details - read only"""
    
    full_name = serializers.SerializerMethodField()
    roles = serializers.SerializerMethodField()
    
    class Meta:
        model = User
        fields = [
            'id', 'email', 'username', 'first_name', 'last_name', 
            'full_name', 'phone_number', 'is_active', 'email_verified', 
            'phone_verified', 'mfa_enabled', 'date_joined', 
            'last_login', 'roles'
        ]
        read_only_fields = fields
    
    def get_full_name(self, obj):
        return obj.get_full_name()
    
    def get_roles(self, obj):
        user_roles = UserRole.objects.filter(user=obj).select_related('role')
        return [ur.role.name for ur in user_roles]


class UserUpdateSerializer(serializers.Serializer):
    """Serializer for updating user profile - validation only"""
    
    first_name = serializers.CharField(required=False, max_length=150)
    last_name = serializers.CharField(required=False, max_length=150)
    username = serializers.CharField(required=False, allow_blank=True, max_length=150)
    phone_number = serializers.CharField(required=False, allow_blank=True, max_length=17)
    
    def validate_username(self, value):
        """Validate username uniqueness"""
        if value:
            user = self.context.get('user')
            if User.objects.filter(username=value).exclude(id=user.id).exists():
                raise serializers.ValidationError("This username is already taken.")
        return value
    
    def validate_phone_number(self, value):
        """Validate phone number format"""
        if value:
            import re
            phone_regex = r'^\+?1?\d{9,15}$'
            if not re.match(phone_regex, value):
                raise serializers.ValidationError(
                    "Phone number must be in format: '+999999999'. Up to 15 digits allowed."
                )
        return value


# ============================================
# PASSWORD MANAGEMENT SERIALIZERS
# ============================================

class ChangePasswordSerializer(serializers.Serializer):
    """Serializer for changing password - validation only"""
    
    old_password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    new_password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    new_password_confirm = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    
    def validate_old_password(self, value):
        """Validate old password"""
        user = self.context.get('user')
        if not user.check_password(value):
            raise serializers.ValidationError("Old password is incorrect.")
        return value
    
    def validate(self, attrs):
        """Validate new password"""
        if attrs['new_password'] != attrs['new_password_confirm']:
            raise serializers.ValidationError({
                "new_password_confirm": "Passwords do not match."
            })
        
        user = self.context.get('user')
        try:
            validate_password(attrs['new_password'], user)
        except ValidationError as e:
            raise serializers.ValidationError({"new_password": list(e.messages)})
        
        return attrs


class PasswordResetRequestSerializer(serializers.Serializer):
    """Serializer for requesting password reset - validation only"""
    
    email = serializers.EmailField(required=True)
    
    def validate_email(self, value):
        """Normalize email (don't reveal if user exists)"""
        return value.lower()


class PasswordResetConfirmSerializer(serializers.Serializer):
    """Serializer for confirming password reset - validation only"""
    
    token = serializers.CharField(required=True)
    new_password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    new_password_confirm = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    
    def validate(self, attrs):
        """Validate passwords match and strength"""
        if attrs['new_password'] != attrs['new_password_confirm']:
            raise serializers.ValidationError({
                "new_password_confirm": "Passwords do not match."
            })
        
        try:
            validate_password(attrs['new_password'])
        except ValidationError as e:
            raise serializers.ValidationError({"new_password": list(e.messages)})
        
        return attrs


# ============================================
# EMAIL VERIFICATION SERIALIZERS
# ============================================

class EmailVerificationSerializer(serializers.Serializer):
    """Serializer for email verification - validation only"""
    
    token = serializers.CharField(required=True, min_length=1)


class ResendVerificationEmailSerializer(serializers.Serializer):
    """Serializer for resending verification email - validation only"""
    
    email = serializers.EmailField(required=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()


# ============================================
# TOKEN SERIALIZERS
# ============================================

class RefreshTokenSerializer(serializers.Serializer):
    """Serializer for refreshing access token - validation only"""
    
    refresh_token = serializers.CharField(required=True, min_length=1)


class TokenResponseSerializer(serializers.Serializer):
    """Serializer for token response - read only"""
    
    access_token = serializers.CharField(read_only=True)
    refresh_token = serializers.CharField(read_only=True)
    token_type = serializers.CharField(read_only=True, default="Bearer")
    expires_in = serializers.IntegerField(read_only=True)
    user = UserSerializer(read_only=True)


# ============================================
# MFA SERIALIZERS
# ============================================

class MFAEnableSerializer(serializers.Serializer):
    """Serializer for enabling MFA - validation only"""
    
    password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    
    def validate_password(self, value):
        """Validate password"""
        user = self.context.get('user')
        if not user.check_password(value):
            raise serializers.ValidationError("Password is incorrect.")
        return value


class MFAVerifySerializer(serializers.Serializer):
    """Serializer for verifying MFA code - validation only"""
    
    code = serializers.CharField(required=True, min_length=6, max_length=6)
    
    def validate_code(self, value):
        """Validate code is numeric"""
        if not value.isdigit():
            raise serializers.ValidationError("Code must be 6 digits.")
        return value


class MFADisableSerializer(serializers.Serializer):
    """Serializer for disabling MFA - validation only"""
    
    password = serializers.CharField(required=True, write_only=True, style={'input_type': 'password'})
    code = serializers.CharField(required=True, min_length=6, max_length=6)
    
    def validate_code(self, value):
        """Validate code is numeric"""
        if not value.isdigit():
            raise serializers.ValidationError("Code must be 6 digits.")
        return value
    
    def validate_password(self, value):
        """Validate password"""
        user = self.context.get('user')
        if not user.check_password(value):
            raise serializers.ValidationError("Password is incorrect.")
        return value


class MFALoginSerializer(serializers.Serializer):
    """Serializer for MFA login verification - validation only"""
    
    email = serializers.EmailField(required=True)
    code = serializers.CharField(required=True, min_length=6, max_length=6)
    temp_token = serializers.CharField(required=True, min_length=1)
    device_name = serializers.CharField(required=False, allow_blank=True)
    device_type = serializers.CharField(required=False, allow_blank=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()
    
    def validate_code(self, value):
        """Validate code is numeric"""
        if not value.isdigit():
            raise serializers.ValidationError("Code must be 6 digits.")
        return value


class MFABackupCodeSerializer(serializers.Serializer):
    """Serializer for using MFA backup code - validation only"""
    
    email = serializers.EmailField(required=True)
    backup_code = serializers.CharField(required=True, min_length=1)
    temp_token = serializers.CharField(required=True, min_length=1)
    device_name = serializers.CharField(required=False, allow_blank=True)
    device_type = serializers.CharField(required=False, allow_blank=True)
    
    def validate_email(self, value):
        """Normalize email"""
        return value.lower()


# ============================================
# ROLE SERIALIZERS
# ============================================

class RoleSerializer(serializers.ModelSerializer):
    """Serializer for roles"""
    
    class Meta:
        model = Role
        fields = ['id', 'name', 'description', 'permissions', 'created_at', 'updated_at']
        read_only_fields = ['id', 'created_at', 'updated_at']
    
    def validate_name(self, value):
        """Validate role name uniqueness"""
        instance = getattr(self, 'instance', None)
        if instance:
            # Update case
            if Role.objects.filter(name=value).exclude(id=instance.id).exists():
                raise serializers.ValidationError("A role with this name already exists.")
        else:
            # Create case
            if Role.objects.filter(name=value).exists():
                raise serializers.ValidationError("A role with this name already exists.")
        return value


class UserRoleSerializer(serializers.ModelSerializer):
    """Serializer for user roles - read only"""
    
    role_name = serializers.CharField(source='role.name', read_only=True)
    user_email = serializers.CharField(source='user.email', read_only=True)
    assigned_by_email = serializers.CharField(source='assigned_by.email', read_only=True)
    
    class Meta:
        model = UserRole
        fields = [
            'id', 'user', 'user_email', 'role', 'role_name', 
            'assigned_by', 'assigned_by_email', 'assigned_at'
        ]
        read_only_fields = fields


class AssignRoleSerializer(serializers.Serializer):
    """Serializer for assigning roles to users - validation only"""
    
    user_id = serializers.UUIDField(required=True)
    role_id = serializers.UUIDField(required=True)
    
    def validate_user_id(self, value):
        """Validate user exists"""
        if not User.objects.filter(id=value).exists():
            raise serializers.ValidationError("User does not exist.")
        return value
    
    def validate_role_id(self, value):
        """Validate role exists"""
        if not Role.objects.filter(id=value).exists():
            raise serializers.ValidationError("Role does not exist.")
        return value
    
    def validate(self, attrs):
        """Validate user doesn't already have this role"""
        if UserRole.objects.filter(user_id=attrs['user_id'], role_id=attrs['role_id']).exists():
            raise serializers.ValidationError("User already has this role.")
        return attrs


class RemoveRoleSerializer(serializers.Serializer):
    """Serializer for removing roles from users - validation only"""
    
    user_id = serializers.UUIDField(required=True)
    role_id = serializers.UUIDField(required=True)
    
    def validate(self, attrs):
        """Validate user has this role"""
        if not UserRole.objects.filter(user_id=attrs['user_id'], role_id=attrs['role_id']).exists():
            raise serializers.ValidationError("User does not have this role.")
        return attrs


# ============================================
# DEVICE/SESSION MANAGEMENT SERIALIZERS
# ============================================

class RefreshTokenDeviceSerializer(serializers.ModelSerializer):
    """Serializer for viewing active devices/sessions - read only"""
    
    is_current = serializers.SerializerMethodField()
    is_expired_flag = serializers.SerializerMethodField()
    
    class Meta:
        model = RefreshToken
        fields = [
            'id', 'device_name', 'device_type', 'ip_address',
            'is_active', 'is_expired_flag', 'is_current',
            'created_at', 'last_used_at', 'expires_at'
        ]
        read_only_fields = fields
    
    def get_is_current(self, obj):
        """Check if this is the current session"""
        current_token_id = self.context.get('current_token_id')
        if current_token_id:
            return str(obj.id) == str(current_token_id)
        return False
    
    def get_is_expired_flag(self, obj):
        return obj.is_expired()


class RevokeDeviceSerializer(serializers.Serializer):
    """Serializer for revoking a device/session - validation only"""
    
    token_id = serializers.UUIDField(required=True)
    
    def validate_token_id(self, value):
        """Validate token exists and belongs to user"""
        user = self.context.get('user')
        if not RefreshToken.objects.filter(id=value, user=user, is_active=True).exists():
            raise serializers.ValidationError("Invalid or inactive token.")
        return value


# ============================================
# LOGIN HISTORY SERIALIZER
# ============================================

class LoginHistorySerializer(serializers.ModelSerializer):
    """Serializer for login history - read only"""
    
    class Meta:
        model = LoginHistory
        fields = [
            'id', 'email', 'success', 'failure_reason',
            'ip_address', 'user_agent', 'country', 'city', 'created_at'
        ]
        read_only_fields = fields

