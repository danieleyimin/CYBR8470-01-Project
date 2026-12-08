from django import forms
from django.contrib.auth import get_user_model

from .models import Asset, Vulnerability


class AssetForm(forms.ModelForm):
    class Meta:
        model = Asset
        fields = ('hostname', 'ip_address', 'os_version', 'department')
        widgets = {
            'hostname': forms.TextInput(attrs={'placeholder': 'e.g. app-server-01'}),
            'ip_address': forms.TextInput(attrs={'placeholder': 'e.g. 192.168.1.20'}),
            'os_version': forms.TextInput(attrs={'placeholder': 'e.g. Ubuntu 22.04 LTS'}),
            'department': forms.TextInput(attrs={'placeholder': 'e.g. Engineering'}),
        }


class VulnerabilityForm(forms.ModelForm):
    class Meta:
        model = Vulnerability
        fields = ('asset', 'cve_id', 'cvss_score', 'status', 'assigned_to')
        widgets = {
            'cve_id': forms.TextInput(attrs={'placeholder': 'CVE-2024-12345'}),
            'cvss_score': forms.NumberInput(attrs={'min': '0', 'max': '10', 'step': '0.1'}),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['assigned_to'].queryset = get_user_model().objects.filter(
            is_active=True
        ).order_by('username')
        self.fields['assigned_to'].required = False
        self.fields['assigned_to'].empty_label = 'Unassigned'
