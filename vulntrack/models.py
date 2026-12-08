from django.contrib.auth import get_user_model
from django.core.validators import MaxValueValidator, MinValueValidator, RegexValidator
from django.db import models


class Asset(models.Model):
    hostname = models.CharField(max_length=255, unique=True)
    ip_address = models.GenericIPAddressField()
    os_version = models.CharField(max_length=100)
    department = models.CharField(max_length=100)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.hostname


class Vulnerability(models.Model):
    RISK_LEVELS = [
        ('LOW', 'Low'),
        ('MED', 'Medium'),
        ('HIGH', 'High'),
        ('CRIT', 'Critical'),
    ]
    STATUS_CHOICES = [
        ('OPEN', 'Open'),
        ('PROG', 'In Progress'),
        ('PATCH', 'Patched'),
        ('ACCEP', 'Risk Accepted'),
    ]
    
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE, related_name='vulnerabilities')
    cve_id = models.CharField(
        max_length=50,
        validators=[
            RegexValidator(
                regex=r'^CVE-\d{4}-\d{4,}$',
                message='Enter a CVE ID in the format CVE-YYYY-NNNN.',
            )
        ],
    )
    cvss_score = models.FloatField(
        validators=[MinValueValidator(0), MaxValueValidator(10)]
    )
    risk_level = models.CharField(max_length=10, choices=RISK_LEVELS, blank=True, editable=False)
    status = models.CharField(max_length=10, choices=STATUS_CHOICES, default='OPEN')
    assigned_to = models.ForeignKey(
        get_user_model(),
        on_delete=models.SET_NULL,
        related_name='assigned_vulnerabilities',
        blank=True,
        null=True,
    )
    discovered_date = models.DateTimeField(auto_now_add=True)

    def save(self, *args, **kwargs):
        if self.cvss_score < 4:
            self.risk_level = 'LOW'
        elif self.cvss_score < 7:
            self.risk_level = 'MED'
        elif self.cvss_score < 9:
            self.risk_level = 'HIGH'
        else:
            self.risk_level = 'CRIT'
        update_fields = kwargs.get('update_fields')
        if update_fields is not None and 'cvss_score' in update_fields:
            kwargs['update_fields'] = set(update_fields) | {'risk_level'}
        super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.cve_id} on {self.asset.hostname}"