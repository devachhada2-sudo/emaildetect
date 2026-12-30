from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('register/', views.register, name='register'),
    path('scanner/', views.scanner, name='scanner'),
    path('results/<int:scan_id>/', views.scan_results, name='scan_results'),
    path('history/', views.scan_history, name='scan_history'),
]
