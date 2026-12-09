from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from vulntrack.models import Asset, Vulnerability


DEMO_ASSETS = (
    {
        'hostname': 'demo-web-01',
        'ip_address': '192.168.10.10',
        'os_version': 'Ubuntu 22.04 LTS',
        'department': 'Engineering',
    },
    {
        'hostname': 'demo-transfer-01',
        'ip_address': '192.168.10.20',
        'os_version': 'Windows Server 2022',
        'department': 'Operations',
    },
    {
        'hostname': 'demo-edge-01',
        'ip_address': '192.168.10.30',
        'os_version': 'Debian 12',
        'department': 'Platform',
    },
)

DEMO_VULNERABILITIES = (
    ('demo-web-01', 'CVE-2021-44228', 10.0, 'OPEN'),
    ('demo-transfer-01', 'CVE-2023-34362', 9.8, 'PROG'),
    ('demo-edge-01', 'CVE-2023-4863', 8.8, 'PATCH'),
    ('demo-web-01', 'CVE-2021-45046', 9.0, 'OPEN'),
)


class Command(BaseCommand):
    help = 'Add a small, repeatable demonstration inventory and CVE set.'

    @transaction.atomic
    def handle(self, *args, **options):
        assets = {}
        created_assets = 0
        created_findings = 0

        for values in DEMO_ASSETS:
            asset, created = Asset.objects.get_or_create(
                hostname=values['hostname'],
                defaults={
                    'ip_address': values['ip_address'],
                    'os_version': values['os_version'],
                    'department': values['department'],
                },
            )
            if any(
                getattr(asset, field) != value
                for field, value in values.items()
                if field != 'hostname'
            ):
                raise CommandError(
                    f"Existing asset {asset.hostname} differs from the demo record; "
                    'it was not changed.'
                )
            assets[asset.hostname] = asset
            created_assets += int(created)

        for hostname, cve_id, cvss_score, status in DEMO_VULNERABILITIES:
            finding, created = Vulnerability.objects.get_or_create(
                asset=assets[hostname],
                cve_id=cve_id,
                defaults={
                    'cvss_score': cvss_score,
                    'status': status,
                },
            )
            if not created and (
                finding.cvss_score != cvss_score or finding.status != status
            ):
                raise CommandError(
                    f"Existing {cve_id} on {hostname} differs from the demo record; "
                    'it was not changed.'
                )
            created_findings += int(created)

        self.stdout.write(self.style.SUCCESS(
            f'Demo data ready: {created_assets} assets and '
            f'{created_findings} vulnerabilities added.'
        ))
