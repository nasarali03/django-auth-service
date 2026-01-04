# accounts/urls.py
from django.urls import path
from accounts.views.signup import UserRegistrationView, VerifyEmailView
from accounts.views.login import UserLoginView, VerifyLoginOTPView, ResendLoginOTPView

urlpatterns = [
    path('auth/register/', UserRegistrationView.as_view(), name='user-register'),
    path('auth/verify-email/', VerifyEmailView.as_view(), name='verify-email'),
    path('auth/login/', UserLoginView.as_view(), name='user-login'),
    path('auth/verify-otp/', VerifyLoginOTPView.as_view(), name='verify-otp'),
    path('auth/resend-otp/', ResendLoginOTPView.as_view(), name='resend-otp')
]