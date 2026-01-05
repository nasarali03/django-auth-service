import random
from datetime import timedelta
from django.conf import settings
from rest_framework import status
from django.utils import timezone
from django.db import transaction
from rest_framework.views import APIView
from accounts.models import RefreshToken
from django.contrib.auth import authenticate
from rest_framework.response import Response
from rest_framework.permissions import AllowAny
from accounts.models import User, LoginOTP, LoginHistory
from rest_framework_simplejwt.tokens import RefreshToken as JWT_RefreshToken

from multifactorauthentication.models import TwoFactorAuth, OTPLog
from accounts.serializers import (
    UserLoginSerializer, 
    VerifyLoginOTPSerializer,
    ResendLoginOTPSerializer,
    UserSerializer
)

class UserLoginView(APIView):
    """
    API View for user login (Step 1: Credentials verification)
    
    POST /api/auth/login/
    """
    permission_classes = [AllowAny]
    serializer_class = UserLoginSerializer
    def post(self, request):
        """
        Authenticate user and send OTP
        
        Request Body:
        {
            "email": "user@example.com",
            "password": "password123",
            "device_name": "Chrome Browser",  # optional
            "device_type": "desktop"  # optional
        }
        
        Response (200):
        {
            "message": "OTP sent successfully",
            "otp_sent_to": "email",
            "expires_in": 300
        }
        """
        
        # Validate input
        serializer = self.serializer_class(data=request.data)
        if not serializer.is_valid():
            return Response(
                {
                    "error": "Validation failed",
                    "details": serializer.errors
                },
                status=status.HTTP_400_BAD_REQUEST
            )
        
        validated_data = serializer.validated_data
        email = validated_data['email']
        password = validated_data['password']
        
        # Get client info
        ip_address = self._get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        
        try:
            # Check if user exists
            try:
                user = User.objects.get(email=email)  # Changed from TwoFactorAuth to User
            except User.DoesNotExist:
                # Log failed attempt
                self._log_login_attempt(
                    email=email,
                    success=False,
                    failure_reason="User does not exist",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                return Response(
                    {
                        "error": "Invalid email or password"
                    },
                    status=status.HTTP_401_UNAUTHORIZED
                )
            
            # Check if user is active
            if not user.is_active:
                self._log_login_attempt(
                    user=user,
                    email=email,
                    success=False,
                    failure_reason="Account is deactivated",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                return Response(
                    {
                        "error": "This account has been deactivated"
                    },
                    status=status.HTTP_401_UNAUTHORIZED
                )
            
            # Authenticate user
            authenticated_user = authenticate(email=email, password=password)
            if not authenticated_user:
                self._log_login_attempt(
                    user=user,
                    email=email,
                    success=False,
                    failure_reason="Invalid password",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                return Response(
                    {
                        "error": "Invalid email or password"
                    },
                    status=status.HTTP_401_UNAUTHORIZED
                )
            
            # Get or create TwoFactorAuth record
            two_factor, created = TwoFactorAuth.objects.get_or_create(
                user=user,
                defaults={'default_method': 'email', 'is_enabled': True}
            )
            
            # Check if email is verified from TwoFactorAuth table
            if not two_factor.is_email_verified:
                self._log_login_attempt(
                    user=user,
                    email=email,
                    success=False,
                    failure_reason="Email not verified",
                    ip_address=ip_address,
                    user_agent=user_agent
                )
                return Response(
                    {
                        "error": "Email address not verified. Please verify your email before logging in."
                    },
                    status=status.HTTP_403_FORBIDDEN
                )
            
            # Generate OTP
            otp_code = self._generate_otp()
            print("otp code is:", otp_code)
            
            # Update TwoFactorAuth with pending OTP
            two_factor.pending_otp = otp_code
            two_factor.pending_method = 'email'
            two_factor.pending_otp_created_at = timezone.now()
            two_factor.pending_otp_expires_at = timezone.now() + timedelta(minutes=5)
            
            if not two_factor.first_otp_sent:
                two_factor.first_otp_sent = timezone.now()
            two_factor.last_otp_sent = timezone.now()
            two_factor.save()
            
            # Create OTP log
            OTPLog.objects.create(
                two_factor=two_factor,
                user=user,
                otp_code=otp_code,
                method='email',
                status='generated',
                ip_address=ip_address,
                user_agent=user_agent,
                expires_at=two_factor.pending_otp_expires_at
            )
            
            # TODO: Send OTP via email
            # self._send_otp_email(user, otp_code)
            
            return Response(
                {
                    "message": "OTP sent successfully",
                    "otp_sent_to": "email",
                    "expires_in": 300,
                    "otp_code": otp_code  # REMOVE IN PRODUCTION
                },
                status=status.HTTP_200_OK
            )
            
        except Exception as e:
            return Response(
                {
                    "error": "Login failed",
                    "details": str(e)
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    def _generate_otp(self):
        """Generate 6-digit OTP"""
        return str(random.randint(100000, 999999))
    
    def _get_client_ip(self, request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
    
    def _log_login_attempt(self, email, success, ip_address, user_agent, user=None, failure_reason=''):
        """Log login attempt"""
        LoginHistory.objects.create(
            user=user,
            email=email,
            success=success,
            failure_reason=failure_reason,
            ip_address=ip_address,
            user_agent=user_agent
        )
    
    def _send_otp_email(self, user, otp_code):
        """
        Send OTP via email
        TODO: Implement email sending logic
        """
        # Example:
        # subject = "Your Login OTP"
        # message = f"Your OTP is: {otp_code}. Valid for 5 minutes."
        # send_mail(subject, message, 'from@example.com', [user.email])
        pass


class VerifyLoginOTPView(APIView):
    """
    API View for verifying login OTP (Step 2: OTP verification)
    
    POST /api/auth/verify-otp/
    """
    permission_classes = [AllowAny]
    serializer_class = VerifyLoginOTPSerializer
    def post(self, request):
        """
        Verify OTP and complete login
        
        Request Body:
        {
            "email": "user@example.com",
            "otp_code": "123456",
            "device_name": "Chrome Browser",  # optional
            "device_type": "desktop"  # optional
        }
        
        Response (200):
        {
            "message": "Login successful",
            "access_token": "jwt-access-token",
            "refresh_token": "jwt-refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "user": { user data }
        }
        """
        
        # Validate input
        serializer = self.serializer_class(data=request.data)
        if not serializer.is_valid():
            return Response(
                {
                    "error": "Validation failed",
                    "details": serializer.errors
                },
                status=status.HTTP_400_BAD_REQUEST
            )
        
        validated_data = serializer.validated_data
        email = validated_data['email']
        otp_code = validated_data['otp_code']
        
        try:    
            # Get user
            try:
                user = User.objects.get(email=email)
            except User.DoesNotExist:
                return Response(
                    {
                        "error": "User not found"
                    },
                    status=status.HTTP_404_NOT_FOUND
                )         
                
            try:
                two_factor = TwoFactorAuth.objects.get(user=user)
            except TwoFactorAuth.DoesNotExist:
                return Response(
                    {
                        "error": "Two-factor authentication not set up. Please contact support."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
             # Check if pending OTP exists and is valid
            if not two_factor.pending_otp:
                return Response(
                    {
                        "error": "No valid OTP found. Please login again."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            if not two_factor.is_pending_otp_valid():
                return Response(
                    {
                        "error": "OTP has expired. Please request a new one."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Get the latest OTP log for this session
            try:
                otp_log = two_factor.otp_logs.filter(
                    status__in=['generated', 'sent', 'failed']
                ).latest('generated_at')
            except OTPLog.DoesNotExist:
                return Response(
                    {
                        "error": "OTP log not found. Please login again."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Check if max attempts exceeded
            if not otp_log.can_attempt():
                otp_log.status = 'expired'
                otp_log.failure_reason = 'Maximum attempts exceeded'
                otp_log.save()
                
                # Clear pending OTP
                two_factor.pending_otp = None
                two_factor.pending_method = None
                two_factor.save()
                
                return Response(
                    {
                        "error": "Maximum OTP attempts exceeded. Please login again."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Verify OTP code
            with transaction.atomic():
                otp_log.attempt_count += 1
                
                if two_factor.pending_otp != otp_code:
                    otp_log.status = 'failed'
                    otp_log.failure_reason = 'Invalid OTP code'
                    otp_log.save()
                    
                    remaining_attempts = otp_log.max_attempts - otp_log.attempt_count
                    return Response(
                        {
                            "error": "Invalid OTP code",
                            "remaining_attempts": remaining_attempts
                        },
                        status=status.HTTP_400_BAD_REQUEST
                    )
                
                # Mark OTP as verified
                otp_log.status = 'verified'
                otp_log.verified_at = timezone.now()
                otp_log.save()
                
                # Clear pending OTP
                two_factor.pending_otp = None
                two_factor.pending_method = None
                two_factor.pending_otp_created_at = None
                two_factor.pending_otp_expires_at = None
                two_factor.save()
            
            # Generate access and refresh tokens
            tokens = self._generate_tokens(user, request, validated_data)
            
            # Update last login
            user.last_login = timezone.now()
            user.save(update_fields=['last_login'])
            
            # Log successful login
            ip_address = self._get_client_ip(request)
            user_agent = request.META.get('HTTP_USER_AGENT', '')
            LoginHistory.objects.create(
                user=user,
                email=email,
                success=True,
                ip_address=ip_address,
                user_agent=user_agent
            )
            
            # Prepare response
            user_serializer = UserSerializer(user)
            
            return Response(
                {
                    "message": "Login successful",
                    "access_token": tokens['access_token'],
                    "refresh_token": tokens['refresh_token'],
                    "token_type": "Bearer",
                    "expires_in": tokens['expires_in'],
                    "user": user_serializer.data
                },
                status=status.HTTP_200_OK
            )
            
        except Exception as e:
            return Response(
                {
                    "error": "OTP verification failed",
                    "details": str(e)
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    def _generate_tokens(self, user, request, validated_data):
        """
        Generate access and refresh tokens using django-rest-framework-simplejwt
        """
        # Generate JWT tokens using simplejwt
        refresh = JWT_RefreshToken.for_user(user)
        
        # Add custom claims if needed
        refresh['email'] = user.email
               
        # Get access token
        access_token = refresh.access_token
        
        # Store refresh token in database for tracking
        ip_address = self._get_client_ip(request)
        user_agent = request.META.get('HTTP_USER_AGENT', '')
        
        RefreshToken.objects.create(
            user=user,
            token=str(refresh),
            device_name=validated_data.get('device_name', ''),
            device_type=validated_data.get('device_type', ''),
            ip_address=ip_address,
            user_agent=user_agent,
            expires_at=timezone.now() + timedelta(days=7)
        )
        
        # Get access token lifetime from settings
        from rest_framework_simplejwt.settings import api_settings
        access_token_lifetime = api_settings.ACCESS_TOKEN_LIFETIME
        
        return {
            'access_token': str(access_token),
            'refresh_token': str(refresh),
            'expires_in': int(access_token_lifetime.total_seconds())
        }
    
    def _get_client_ip(self, request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip


class ResendLoginOTPView(APIView):
    """
    API View for resending login OTP
    
    POST /api/auth/resend-otp/
    """
    permission_classes = [AllowAny]
    serializer_class = ResendLoginOTPSerializer
    
    def post(self, request):
        """
        Resend OTP to user
        
        Request Body:
        {
            "email": "user@example.com"
        }
        
        Response (200):
        {
            "message": "OTP resent successfully",
            "otp_sent_to": "email",
            "expires_in": 300
        }
        
        Response (429 - Too Many Requests):
        {
            "error": "Please wait before requesting a new OTP",
            "remaining_time": 120,  # seconds until current OTP expires
            "expires_at": "2024-01-01T12:05:00Z"
        }
        """
        
        # Validate input
        serializer = self.serializer_class(data=request.data)
        if not serializer.is_valid():
            return Response(
                {
                    "error": "Validation failed",
                    "details": serializer.errors
                },
                status=status.HTTP_400_BAD_REQUEST
            )
        
        validated_data = serializer.validated_data
        email = validated_data['email']
        
        try:
            # Get user
            try:
                user = User.objects.get(email=email)
            except User.DoesNotExist:
                return Response(
                    {
                        "error": "User not found"
                    },
                    status=status.HTTP_404_NOT_FOUND
                )
                  
            # Get TwoFactorAuth record
            try:
                two_factor = TwoFactorAuth.objects.get(user=user)
            except TwoFactorAuth.DoesNotExist:
                return Response(
                    {
                        "error": "Two-factor authentication not set up."
                    },
                    status=status.HTTP_400_BAD_REQUEST
                )
            
            # Check if there's a valid pending OTP that hasn't expired
            if two_factor.is_pending_otp_valid():
                # Calculate remaining time until expiry
                remaining_seconds = int((two_factor.pending_otp_expires_at - timezone.now()).total_seconds())
                
                return Response(
                    {
                        "error": "Please wait before requesting a new OTP. A valid OTP is still active.",
                        "remaining_time": remaining_seconds,
                        "expires_at": two_factor.pending_otp_expires_at.isoformat(),
                        "message": f"Please wait {remaining_seconds} seconds before requesting a new OTP."
                    },
                    status=status.HTTP_429_TOO_MANY_REQUESTS
                )
            
            # Generate new OTP
            otp_code = str(random.randint(100000, 999999))
            
            # Get client info
            ip_address = self._get_client_ip(request)
            user_agent = request.META.get('HTTP_USER_AGENT', '')
            
            # Calculate expiry time (5 minutes from now)
            otp_expires_at = timezone.now() + timedelta(minutes=5)
            
            # Update pending OTP
            with transaction.atomic():
                # Mark previous OTP logs as expired
                two_factor.otp_logs.filter(
                    status__in=['generated', 'sent', 'failed']
                ).update(status='expired', failure_reason='New OTP requested')
                
                # Update TwoFactorAuth record
                two_factor.pending_otp = otp_code
                two_factor.pending_method = two_factor.default_method
                two_factor.pending_otp_created_at = timezone.now()
                two_factor.pending_otp_expires_at = otp_expires_at
                two_factor.last_otp_sent = timezone.now()
                two_factor.save()
                
                # Create new OTP log
                OTPLog.objects.create(
                    two_factor=two_factor,
                    user=user,
                    otp_code=otp_code,
                    method=two_factor.default_method,
                    status='generated',
                    ip_address=ip_address,
                    user_agent=user_agent,
                    expires_at=otp_expires_at
                )
            
            # TODO: Send OTP via email
            # self._send_otp_email(user, otp_code)
            
            return Response(
                {
                    "message": "OTP resent successfully",
                    "otp_sent_to": two_factor.default_method,
                    "expires_in": 300,  # 5 minutes in seconds
                    "otp_code": otp_code  # REMOVE IN PRODUCTION
                },
                status=status.HTTP_200_OK
            )
            
        except Exception as e:
            return Response(
                {
                    "error": "Failed to resend OTP",
                    "details": str(e)
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    def _get_client_ip(self, request):
        """Get client IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip
               