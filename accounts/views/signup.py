from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status
from rest_framework.permissions import AllowAny
from django.db import transaction
from django.utils import timezone
from datetime import timedelta
import secrets

from accounts.models import User, EmailVerificationToken
from accounts.serializers import UserRegistrationSerializer, UserSerializer, EmailVerificationSerializer, ResendVerificationEmailSerializer


class UserRegistrationView(APIView):
    """
    API View for user registration
    
    POST /api/auth/register/
    """
    permission_classes = [AllowAny]
    
    def post(self, request):
        """
        Register a new user
        
        Request Body:
        {
            "email": "user@example.com",
            "username": "johndoe",  # optional
            "first_name": "John",
            "last_name": "Doe",
            "phone_number": "+1234567890",  # optional
            "password": "SecurePassword123!",
            "password_confirm": "SecurePassword123!"
        }
        
        Response (201):
        {
            "message": "User registered successfully",
            "user": {
                "id": "uuid",
                "email": "user@example.com",
                "username": "johndoe",
                "first_name": "John",
                "last_name": "Doe",
                ...
            },
            "verification_required": true
        }
        """
        
        # Validate input data
        serializer = UserRegistrationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(
                {
                    "error": "Validation failed",
                    "details": serializer.errors
                },
                status=status.HTTP_400_BAD_REQUEST
            )
        
        validated_data = serializer.validated_data
        
        try:
            with transaction.atomic():
                # Create user
                user = self._create_user(validated_data)
                
                # Generate email verification token
                verification_token = self._create_verification_token(user)
                
                # TODO: Send verification email
                # self._send_verification_email(user, verification_token)
                
                # Prepare response
                user_serializer = UserSerializer(user)
                
                return Response(
                    {
                        "message": "User registered successfully",
                        "user": user_serializer.data,
                        "verification_required": True,
                        "verification_token": verification_token.token  # Remove in production
                    },
                    status=status.HTTP_201_CREATED
                )
                
        except Exception as e:
            return Response(
                {
                    "error": "Registration failed",
                    "details": str(e)
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
    
    def _create_user(self, validated_data):
        """Create user instance"""
        # Remove password_confirm from validated_data
        validated_data.pop('password_confirm', None)
        
        # Extract password
        password = validated_data.pop('password')
        
        # Create user
        user = User.objects.create_user(
            email=validated_data['email'],
            password=password,
            first_name=validated_data['first_name'],
            last_name=validated_data['last_name'],
            username=validated_data.get('username', ''),
            phone_number=validated_data.get('phone_number', ''),
        )
        
        return user
    
    def _create_verification_token(self, user):
        """Generate email verification token"""
        # Generate secure random token
        token = secrets.token_urlsafe(32)
        
        # Set expiration (24 hours from now)
        expires_at = timezone.now() + timedelta(hours=24)
        
        # Create verification token
        verification_token = EmailVerificationToken.objects.create(
            user=user,
            token=token,
            expires_at=expires_at
        )
        print(verification_token.token)
        return verification_token
    
    def _send_verification_email(self, user, verification_token):
        """
        Send verification email to user
        TODO: Implement email sending logic
        """
        # Example:
        # subject = "Verify Your Email"
        # message = f"Click here to verify: {verification_token.token}"
        # send_mail(subject, message, 'from@example.com', [user.email])
        pass

class VerifyEmailView(APIView):
    """
    POST /api/auth/verify-email/
    """
    permission_classes = [AllowAny]
    
    def post(self, request):
        # Use EmailVerificationSerializer to validate
        serializer = EmailVerificationSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"error": "Invalid data"}, status=400)
        
        token = serializer.validated_data['token']
        
        try:
            # Get the token from database
            verification_token = EmailVerificationToken.objects.get(token=token)
            
            # Check if already used
            if verification_token.is_used:
                return Response({"error": "Token already used"}, status=400)
            
            # Check if expired
            if verification_token.is_expired():
                return Response({"error": "Token expired"}, status=400)
            
            # Mark token as used
            verification_token.is_used = True
            verification_token.verified_at = timezone.now()
            verification_token.save()
            
            # Mark user email as verified
            user = verification_token.user
            user.email_verified = True
            user.save(update_fields=['email_verified'])
            
            return Response({
                "message": "Email verified successfully",
                "user": UserSerializer(user).data
            }, status=200)
            
        except EmailVerificationToken.DoesNotExist:
            return Response({"error": "Invalid token"}, status=404)

class ResendVerificationEmailView(APIView):
    permission_classes = [AllowAny]
    
    def post(self, request):
        serializer = ResendVerificationEmailSerializer(data=request.data)
        if not serializer.is_valid():
            return Response({"error": "Invalid email"}, status=400)
        
        email = serializer.validated_data['email']
        user = User.objects.get(email=email)
        
        # Invalidate old tokens
        EmailVerificationToken.objects.filter(user=user, is_used=False).update(is_used=True)
        
        # Create new token (same logic as in registration view)
        token = secrets.token_urlsafe(32)
        expires_at = timezone.now() + timedelta(hours=24)
        
        verification_token = EmailVerificationToken.objects.create(
            user=user,
            token=token,
            expires_at=expires_at
        )
        
        # TODO: Send email
        
        return Response({
            "message": "Verification email sent",
            "token": token  # Remove in production
        }, status=200)