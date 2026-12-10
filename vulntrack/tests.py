from io import StringIO

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, SimpleTestCase, TestCase
from django.urls import reverse

from manage import add_default_runserver_address

from .models import Asset, Vulnerability


APP_PERMISSIONS = (
    'add_asset',
    'view_asset',
    'add_vulnerability',
    'change_vulnerability',
    'view_vulnerability',
)


class AuthenticatedAppTestCase(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user(
            username='tester',
            password='test-password-123',
        )
        self.user.user_permissions.set(Permission.objects.filter(
            content_type__app_label='vulntrack',
            codename__in=APP_PERMISSIONS,
        ))
        self.client.force_login(self.user)


class AssetWorkflowTests(AuthenticatedAppTestCase):
    def test_asset_creation_requires_and_saves_inventory_fields(self):
        response = self.client.post(reverse('asset_create'), {
            'hostname': 'app-server-01',
            'ip_address': '192.168.1.20',
            'os_version': 'Ubuntu 22.04',
            'department': 'Engineering',
        })

        self.assertRedirects(response, reverse('asset_detail', args=[1]))
        asset = Asset.objects.get(hostname='app-server-01')
        self.assertEqual(asset.department, 'Engineering')
        self.assertContains(self.client.get(reverse('assets')), 'app-server-01')

    def test_asset_form_reports_invalid_ip_address(self):
        response = self.client.post(reverse('asset_create'), {
            'hostname': 'app-server-01',
            'ip_address': 'not-an-ip',
            'os_version': 'Ubuntu 22.04',
            'department': 'Engineering',
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Enter a valid IPv4 or IPv6 address.')
        self.assertEqual(Asset.objects.count(), 0)


class VulnerabilityWorkflowTests(AuthenticatedAppTestCase):
    def setUp(self):
        super().setUp()
        self.asset = Asset.objects.create(
            hostname='db-01',
            ip_address='10.0.0.5',
            os_version='Debian 12',
            department='Platform',
        )

    def test_cvss_score_sets_risk_band(self):
        for score, expected_risk in (
            (0.0, 'LOW'),
            (3.9, 'LOW'),
            (4.0, 'MED'),
            (6.9, 'MED'),
            (7.0, 'HIGH'),
            (8.9, 'HIGH'),
            (9.0, 'CRIT'),
            (10.0, 'CRIT'),
        ):
            with self.subTest(score=score):
                vulnerability = Vulnerability.objects.create(
                    asset=self.asset,
                    cve_id=f'CVE-2024-{int(score * 1000):04d}',
                    cvss_score=score,
                    risk_level='LOW',
                )
                self.assertEqual(vulnerability.risk_level, expected_risk)

    def test_cvss_update_recalculates_saved_risk_band(self):
        finding = Vulnerability.objects.create(
            asset=self.asset,
            cve_id='CVE-2024-12345',
            cvss_score=9.8,
            risk_level='LOW',
        )

        finding.cvss_score = 5.1
        finding.save(update_fields=['cvss_score'])
        finding.refresh_from_db()

        self.assertEqual(finding.risk_level, 'MED')

    def test_vulnerability_form_rejects_malformed_cve_and_out_of_range_score(self):
        for cve_id, score in (('CVE-24-1', '8.0'), ('CVE-2024-1234', '10.1')):
            with self.subTest(cve_id=cve_id, score=score):
                response = self.client.post(reverse('vulnerability_create'), {
                    'asset': self.asset.pk,
                    'cve_id': cve_id,
                    'cvss_score': score,
                    'status': 'OPEN',
                })
                self.assertEqual(response.status_code, 200)
                self.assertEqual(Vulnerability.objects.count(), 0)

    def test_create_vulnerability_persists_cve_and_derived_critical_risk(self):
        response = self.client.post(reverse('vulnerability_create'), {
            'asset': self.asset.pk,
            'cve_id': 'CVE-2024-12345',
            'cvss_score': '9.0',
            'status': 'OPEN',
        })

        finding = Vulnerability.objects.get(cve_id='CVE-2024-12345')
        self.assertEqual(finding.risk_level, 'CRIT')
        self.assertRedirects(
            response,
            reverse('vulnerability_detail', args=[finding.pk]),
        )
        filtered = self.client.get(reverse('vulnerabilities'), {
            'risk': 'CRIT',
            'status': 'OPEN',
        })
        self.assertContains(filtered, 'CVE-2024-12345')

    def test_search_treats_sql_payload_as_search_text(self):
        response = self.client.get(reverse('vulnerabilities'), {
            'q': "' OR 1=1 --",
        })

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'No vulnerabilities found')
        self.assertEqual(Asset.objects.count(), 1)

    def test_invalid_asset_filter_does_not_break_vulnerability_list(self):
        response = self.client.get(reverse('vulnerabilities'), {
            'hostname': 'not-an-id',
        })

        self.assertEqual(response.status_code, 200)

    def test_vulnerability_actions_update_status_and_reject_external_redirect(self):
        finding = Vulnerability.objects.create(
            asset=self.asset,
            cve_id='CVE-2024-12345',
            cvss_score=9.8,
            risk_level='LOW',
        )
        response = self.client.post(
            reverse('vulnerability_action', args=[finding.pk]),
            {'action': 'mitigate', 'next': 'https://example.com'},
        )

        finding.refresh_from_db()
        self.assertEqual(finding.status, 'PROG')
        self.assertRedirects(response, reverse('vulnerabilities'))

    def test_assignment_can_be_changed_from_finding_detail(self):
        user = get_user_model().objects.create_user(username='analyst')
        finding = Vulnerability.objects.create(
            asset=self.asset,
            cve_id='CVE-2024-99999',
            cvss_score=6.5,
            risk_level='LOW',
        )

        response = self.client.post(
            reverse('vulnerability_action', args=[finding.pk]),
            {
                'action': 'assign',
                'assigned_to': user.pk,
                'next': reverse('vulnerability_detail', args=[finding.pk]),
            },
        )

        finding.refresh_from_db()
        self.assertEqual(finding.assigned_to, user)
        self.assertRedirects(response, reverse('vulnerability_detail', args=[finding.pk]))


class NavigationTests(AuthenticatedAppTestCase):
    def setUp(self):
        super().setUp()
        self.user.is_staff = True
        self.user.save(update_fields=['is_staff'])
        self.user.user_permissions.add(
            Permission.objects.get(
                content_type__app_label='auth',
                codename='view_user',
            )
        )

    def test_primary_pages_render(self):
        for route_name in (
            'home',
            'vulnerabilities',
            'assets',
            'reports',
            'compliance',
            'users',
            'settings_page',
        ):
            with self.subTest(route=route_name):
                response = self.client.get(reverse(route_name))
                self.assertEqual(response.status_code, 200)
                self.assertContains(response, 'data-theme-toggle')

    def test_theme_toggle_is_available_on_login_and_admin_user_creation(self):
        login_response = self.client.get(reverse('login'))
        self.assertContains(login_response, 'data-theme-toggle')

        admin_user = get_user_model().objects.create_superuser(
            username='theme-admin',
            email='theme-admin@example.com',
            password='test-password-123',
        )
        self.client.force_login(admin_user)
        admin_response = self.client.get(reverse('admin:auth_user_add'))

        self.assertEqual(admin_response.status_code, 200)
        self.assertContains(admin_response, 'data-theme-toggle')
        self.assertContains(admin_response, 'vulntrack/admin.css')

    def test_csv_report_includes_header(self):
        response = self.client.get(reverse('report_csv'))

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'text/csv')
        self.assertIn('CVE ID,Hostname,IP address', response.content.decode())

    def test_csv_report_escapes_spreadsheet_formulas_from_asset_names(self):
        for hostname, address, cve_id in (
            ('=HYPERLINK("https://example.com")', '10.1.1.1', 'CVE-2024-11111'),
            (' =SUM(1,1)', '10.1.1.2', 'CVE-2024-11112'),
        ):
            asset = Asset.objects.create(
                hostname=hostname,
                ip_address=address,
                os_version='Test OS',
                department='Security',
            )
            Vulnerability.objects.create(
                asset=asset,
                cve_id=cve_id,
                cvss_score=5.0,
                risk_level='LOW',
            )

        response = self.client.get(reverse('report_csv'))

        self.assertIn(
            '\'=HYPERLINK(""https://example.com"")',
            response.content.decode(),
        )
        self.assertIn("' =SUM(1,1)", response.content.decode())


class AuthenticationAndAuthorizationTests(TestCase):
    def test_anonymous_users_are_redirected_to_sign_in(self):
        response = self.client.get(reverse('assets'))

        self.assertRedirects(
            response,
            f"{reverse('login')}?next={reverse('assets')}",
        )

    def test_login_succeeds_and_logout_requires_post(self):
        user = get_user_model().objects.create_user(
            username='analyst',
            password='a-strong-test-password',
        )
        response = self.client.post(reverse('login'), {
            'username': 'analyst',
            'password': 'a-strong-test-password',
        })

        self.assertRedirects(response, reverse('home'), fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse('logout')).status_code, 405)
        self.assertRedirects(
            self.client.post(reverse('logout')),
            reverse('login'),
            fetch_redirect_response=False,
        )
        self.assertFalse(user.is_staff)

    def test_authenticated_read_only_user_cannot_create_or_change_records(self):
        user = get_user_model().objects.create_user(username='reader')
        user.user_permissions.add(*Permission.objects.filter(
            content_type__app_label='vulntrack',
            codename__in=('view_asset', 'view_vulnerability'),
        ))
        self.client.force_login(user)
        asset = Asset.objects.create(
            hostname='read-only-asset',
            ip_address='10.1.1.5',
            os_version='Test OS',
            department='Security',
        )
        finding = Vulnerability.objects.create(
            asset=asset,
            cve_id='CVE-2025-12345',
            cvss_score=8.0,
            risk_level='LOW',
        )

        self.assertEqual(self.client.get(reverse('assets')).status_code, 200)
        asset_response = self.client.get(reverse('asset_detail', args=[asset.pk]))
        self.assertEqual(asset_response.status_code, 200)
        self.assertContains(asset_response, 'CVE-2025-12345')
        self.assertEqual(self.client.get(reverse('vulnerability_create')).status_code, 403)
        self.assertEqual(self.client.post(reverse('asset_create'), {}).status_code, 403)
        self.assertEqual(
            self.client.post(
                reverse('vulnerability_action', args=[finding.pk]),
                {'action': 'ignore'},
            ).status_code,
            403,
        )
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'OPEN')

    def test_asset_only_reader_cannot_view_vulnerability_details(self):
        user = get_user_model().objects.create_user(username='inventory-reader')
        user.user_permissions.add(Permission.objects.get(
            content_type__app_label='vulntrack',
            codename='view_asset',
        ))
        asset = Asset.objects.create(
            hostname='limited-asset',
            ip_address='10.1.1.6',
            os_version='Test OS',
            department='Security',
        )
        Vulnerability.objects.create(
            asset=asset,
            cve_id='CVE-2025-88888',
            cvss_score=5.0,
            risk_level='LOW',
        )
        self.client.force_login(user)

        response = self.client.get(reverse('asset_detail', args=[asset.pk]))

        self.assertEqual(response.status_code, 200)
        self.assertNotContains(response, 'CVE-2025-88888')
        self.assertNotContains(response, 'Findings')

    def test_state_changing_form_requires_csrf_token(self):
        user = get_user_model().objects.create_user(username='asset-writer')
        user.user_permissions.add(
            Permission.objects.get(
                content_type__app_label='vulntrack',
                codename='add_asset',
            ),
            Permission.objects.get(
                content_type__app_label='vulntrack',
                codename='view_asset',
            ),
        )
        client = Client(enforce_csrf_checks=True)
        client.force_login(user)

        response = client.post(reverse('asset_create'), {
            'hostname': 'csrf-check',
            'ip_address': '10.2.2.2',
            'os_version': 'Test OS',
            'department': 'Security',
        })

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Asset.objects.filter(hostname='csrf-check').exists())

    def test_staff_pages_are_forbidden_to_nonstaff_users(self):
        user = get_user_model().objects.create_user(username='regular-user')
        self.client.force_login(user)

        self.assertEqual(self.client.get(reverse('users')).status_code, 403)
        self.assertEqual(self.client.get(reverse('settings_page')).status_code, 403)

    def test_role_setup_creates_least_privilege_groups(self):
        call_command('setup_roles', stdout=StringIO())
        analyst = Group.objects.get(name='Security Analyst')
        manager = Group.objects.get(name='Vulnerability Manager')
        analyst_permissions = set(analyst.permissions.values_list('codename', flat=True))
        manager_permissions = set(manager.permissions.values_list('codename', flat=True))

        self.assertIn('add_asset', analyst_permissions)
        self.assertNotIn('change_vulnerability', analyst_permissions)
        self.assertIn('change_vulnerability', manager_permissions)
        self.assertIn('view_asset', manager_permissions)

    def test_login_page_is_available_without_authentication(self):
        response = self.client.get(reverse('login'))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'name="csrfmiddlewaretoken"')


class RunserverDefaultsTests(SimpleTestCase):
    def test_bare_runserver_uses_loopback_port_8080(self):
        argv = ['manage.py', 'runserver']

        add_default_runserver_address(argv)

        self.assertEqual(argv, ['manage.py', 'runserver', '127.0.0.1:8080'])

    def test_explicit_runserver_arguments_are_preserved(self):
        argv = ['manage.py', 'runserver', '127.0.0.1:8081']

        add_default_runserver_address(argv)

        self.assertEqual(argv, ['manage.py', 'runserver', '127.0.0.1:8081'])


class DemoDataCommandTests(TestCase):
    def test_seed_command_is_idempotent_and_assigns_risk_from_cvss(self):
        call_command('seed_demo_data', stdout=StringIO())
        call_command('seed_demo_data', stdout=StringIO())

        self.assertEqual(Asset.objects.count(), 3)
        self.assertEqual(Vulnerability.objects.count(), 4)
        self.assertEqual(
            Vulnerability.objects.get(cve_id='CVE-2021-44228').risk_level,
            'CRIT',
        )
        self.assertEqual(
            Vulnerability.objects.get(cve_id='CVE-2023-4863').risk_level,
            'HIGH',
        )

    def test_seed_command_refuses_to_change_conflicting_assets(self):
        Asset.objects.create(
            hostname='demo-web-01',
            ip_address='192.168.10.99',
            os_version='Custom OS',
            department='Security',
        )

        with self.assertRaises(CommandError):
            call_command('seed_demo_data', stdout=StringIO())

        self.assertEqual(Asset.objects.count(), 1)
        self.assertEqual(Vulnerability.objects.count(), 0)
