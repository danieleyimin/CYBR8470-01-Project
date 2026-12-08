from django.contrib import admin

from .models import Asset, Vulnerability


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ('hostname', 'ip_address', 'os_version', 'department', 'created_at')
    search_fields = ('hostname', 'ip_address', 'os_version', 'department')
    ordering = ('hostname',)


@admin.register(Vulnerability)
class VulnerabilityAdmin(admin.ModelAdmin):
    list_display = ('cve_id', 'asset', 'cvss_score', 'risk_level', 'status', 'assigned_to')
    list_filter = ('risk_level', 'status')
    search_fields = ('cve_id', 'asset__hostname', 'asset__ip_address')
    list_select_related = ('asset', 'assigned_to')
