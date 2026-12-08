"""
URL configuration for vulntrack project.

The `urlpatterns` list routes URLs to views. For more information please see:
    https://docs.djangoproject.com/en/5.1/topics/http/urls/
Examples:
Function views
    1. Add an import:  from my_app import views
    2. Add a URL to urlpatterns:  path('', views.home, name='home')
Class-based views
    1. Add an import:  from other_app.views import Home
    2. Add a URL to urlpatterns:  path('', Home.as_view(), name='home')
Including another URLconf
    1. Import the include() function: from django.urls import include, path
    2. Add a URL to urlpatterns:  path('blog/', include('blog.urls'))
"""
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import path

from . import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path(
        'login/',
        auth_views.LoginView.as_view(template_name='vulntrack/login.html'),
        name='login',
    ),
    path(
        'logout/',
        auth_views.LogoutView.as_view(next_page='login'),
        name='logout',
    ),
    path('', views.home, name='home'),
    path('vulnerabilities/', views.vulnerability_list, name='vulnerabilities'),
    path('vulnerabilities/add/', views.vulnerability_create, name='vulnerability_create'),
    path('vulnerabilities/<int:pk>/', views.vulnerability_detail, name='vulnerability_detail'),
    path('vulnerabilities/<int:pk>/action/', views.vulnerability_action, name='vulnerability_action'),
    path('assets/', views.asset_list, name='assets'),
    path('assets/add/', views.asset_create, name='asset_create'),
    path('assets/<int:pk>/', views.asset_detail, name='asset_detail'),
    path('reports/', views.reports, name='reports'),
    path('reports/export/', views.report_csv, name='report_csv'),
    path('compliance/', views.compliance, name='compliance'),
    path('users/', views.users, name='users'),
    path('settings/', views.settings_page, name='settings_page'),
]
