import csv
from functools import wraps

from django.core.paginator import Paginator
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db.models import Count, Q
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.contrib.auth.views import redirect_to_login
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from .forms import AssetForm, VulnerabilityForm
from .models import Asset, Vulnerability


def permission_required(permission, raise_exception=True):
    permissions = (permission,) if isinstance(permission, str) else tuple(permission)

    def decorator(view_func):
        @wraps(view_func)
        def wrapped(request, *args, **kwargs):
            if not request.user.is_authenticated:
                return redirect_to_login(request.get_full_path())
            if not request.user.has_perms(permissions):
                if raise_exception:
                    raise PermissionDenied
                return redirect_to_login(request.get_full_path())
            return view_func(request, *args, **kwargs)

        return wrapped

    return decorator


def staff_required(view_func):
    @wraps(view_func)
    def wrapped(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())
        if not request.user.is_staff:
            raise PermissionDenied
        return view_func(request, *args, **kwargs)

    return wrapped


def _asset_pk(value):
    if not value.isascii() or not value.isdecimal() or len(value) > 19:
        return None
    asset_id = int(value)
    if 0 < asset_id <= 9223372036854775807:
        return asset_id
    return None


@permission_required(
    ('vulntrack.view_asset', 'vulntrack.view_vulnerability'),
    raise_exception=True,
)
def home(request):
    vulnerabilities = Vulnerability.objects.select_related('asset').order_by('-discovered_date')
    return render(request, 'vulntrack/dashboard.html', {
        'active_nav': 'home',
        'asset_count': Asset.objects.count(),
        'vulnerability_count': Vulnerability.objects.count(),
        'open_count': Vulnerability.objects.filter(status='OPEN').count(),
        'critical_count': Vulnerability.objects.filter(risk_level='CRIT').count(),
        'recent_vulnerabilities': vulnerabilities[:5],
        'recent_assets': Asset.objects.order_by('-created_at')[:5],
    })


@permission_required(
    ('vulntrack.view_asset', 'vulntrack.view_vulnerability'),
    raise_exception=True,
)
def vulnerability_list(request):
    vulnerabilities = Vulnerability.objects.select_related(
        'asset', 'assigned_to'
    ).order_by('-discovered_date')
    query = request.GET.get('q', '').strip()
    if query:
        vulnerabilities = vulnerabilities.filter(
            Q(cve_id__icontains=query)
            | Q(asset__hostname__icontains=query)
            | Q(asset__ip_address__icontains=query)
            | Q(asset__department__icontains=query)
        )

    risk = request.GET.get('risk', '')
    if risk in dict(Vulnerability.RISK_LEVELS):
        vulnerabilities = vulnerabilities.filter(risk_level=risk)
    status = request.GET.get('status', '')
    if status in dict(Vulnerability.STATUS_CHOICES):
        vulnerabilities = vulnerabilities.filter(status=status)
    hostname = request.GET.get('hostname', '')
    asset_id = _asset_pk(hostname)
    if asset_id is not None:
        vulnerabilities = vulnerabilities.filter(asset_id=asset_id)

    page_obj = Paginator(vulnerabilities, 10).get_page(request.GET.get('page'))
    return render(request, 'vulntrack/vulnerability_list.html', {
        'active_nav': 'vulnerabilities',
        'page_obj': page_obj,
        'query': query,
        'selected_risk': risk,
        'selected_status': status,
        'selected_hostname': hostname,
        'risk_levels': Vulnerability.RISK_LEVELS,
        'statuses': Vulnerability.STATUS_CHOICES,
        'assets': Asset.objects.order_by('hostname'),
        'users': (
            get_user_model().objects.filter(is_active=True).order_by('username')
            if request.user.has_perm('vulntrack.change_vulnerability')
            else get_user_model().objects.none()
        ),
    })


@permission_required(
    (
        'vulntrack.add_vulnerability',
        'vulntrack.view_asset',
        'vulntrack.view_vulnerability',
    ),
    raise_exception=True,
)
def vulnerability_create(request):
    initial = {}
    asset_id = _asset_pk(request.GET.get('asset', ''))
    if asset_id is not None and Asset.objects.filter(pk=asset_id).exists():
        initial['asset'] = asset_id
    form = VulnerabilityForm(request.POST or None, initial=initial)
    if request.method == 'POST' and form.is_valid():
        vulnerability = form.save()
        messages.success(request, f'{vulnerability.cve_id} was added to {vulnerability.asset.hostname}.')
        return redirect('vulnerability_detail', pk=vulnerability.pk)
    return render(request, 'vulntrack/vulnerability_form.html', {
        'active_nav': 'vulnerabilities',
        'form': form,
        'page_title': 'Add vulnerability',
    })


@permission_required(
    ('vulntrack.view_vulnerability', 'vulntrack.view_asset'),
    raise_exception=True,
)
def vulnerability_detail(request, pk):
    vulnerability = get_object_or_404(
        Vulnerability.objects.select_related('asset', 'assigned_to'), pk=pk
    )
    return render(request, 'vulntrack/vulnerability_detail.html', {
        'active_nav': 'vulnerabilities',
        'vulnerability': vulnerability,
        'users': (
            get_user_model().objects.filter(is_active=True).order_by('username')
            if request.user.has_perm('vulntrack.change_vulnerability')
            else get_user_model().objects.none()
        ),
    })


@permission_required(
    (
        'vulntrack.change_vulnerability',
        'vulntrack.view_asset',
        'vulntrack.view_vulnerability',
    ),
    raise_exception=True,
)
@require_POST
def vulnerability_action(request, pk):
    vulnerability = get_object_or_404(Vulnerability, pk=pk)
    action = request.POST.get('action')
    if action == 'ignore':
        vulnerability.status = 'ACCEP'
        vulnerability.save(update_fields=['status', 'risk_level'])
        messages.success(request, f'{vulnerability.cve_id} was marked as risk accepted.')
    elif action == 'mitigate':
        vulnerability.status = 'PROG'
        vulnerability.save(update_fields=['status', 'risk_level'])
        messages.success(request, f'{vulnerability.cve_id} was moved to in progress.')
    elif action == 'assign':
        assignee_id = request.POST.get('assigned_to')
        if not assignee_id:
            messages.error(request, 'Choose a user before assigning this vulnerability.')
        else:
            assignee = get_user_model().objects.filter(
                pk=assignee_id, is_active=True
            ).first()
            if assignee is None:
                messages.error(request, 'The selected user is not available.')
            else:
                vulnerability.assigned_to = assignee
                vulnerability.save(update_fields=['assigned_to', 'risk_level'])
                messages.success(request, f'{vulnerability.cve_id} was assigned to {assignee.username}.')
    else:
        messages.error(request, 'That vulnerability action is not supported.')
    next_url = request.POST.get('next', '')
    if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        return redirect(next_url)
    return redirect('vulnerabilities')


@permission_required('vulntrack.view_asset', raise_exception=True)
def asset_list(request):
    query = request.GET.get('q', '').strip()
    assets = Asset.objects.annotate(
        vulnerability_count=Count('vulnerabilities')
    ).order_by('hostname')
    if query:
        assets = assets.filter(
            Q(hostname__icontains=query)
            | Q(ip_address__icontains=query)
            | Q(os_version__icontains=query)
            | Q(department__icontains=query)
        )
    return render(request, 'vulntrack/asset_list.html', {
        'active_nav': 'assets',
        'assets': assets,
        'query': query,
    })


@permission_required(
    ('vulntrack.add_asset', 'vulntrack.view_asset'),
    raise_exception=True,
)
def asset_create(request):
    form = AssetForm(request.POST or None)
    if request.method == 'POST' and form.is_valid():
        asset = form.save()
        messages.success(request, f'{asset.hostname} was added to the inventory.')
        return redirect('asset_detail', pk=asset.pk)
    return render(request, 'vulntrack/asset_form.html', {
        'active_nav': 'assets',
        'form': form,
        'page_title': 'Add asset',
    })


@permission_required('vulntrack.view_asset', raise_exception=True)
def asset_detail(request, pk):
    asset = get_object_or_404(Asset, pk=pk)
    vulnerabilities = (
        asset.vulnerabilities.select_related('assigned_to').order_by('-discovered_date')
        if request.user.has_perm('vulntrack.view_vulnerability')
        else []
    )
    return render(request, 'vulntrack/asset_detail.html', {
        'active_nav': 'assets',
        'asset': asset,
        'vulnerabilities': vulnerabilities,
    })


@permission_required(
    ('vulntrack.view_asset', 'vulntrack.view_vulnerability'),
    raise_exception=True,
)
def reports(request):
    vulnerabilities = Vulnerability.objects.select_related('asset').order_by('-discovered_date')
    return render(request, 'vulntrack/reports.html', {
        'active_nav': 'reports',
        'asset_count': Asset.objects.count(),
        'vulnerability_count': vulnerabilities.count(),
        'open_count': vulnerabilities.filter(status='OPEN').count(),
        'critical_count': vulnerabilities.filter(risk_level='CRIT').count(),
        'patched_count': vulnerabilities.filter(status='PATCH').count(),
        'vulnerabilities': vulnerabilities[:20],
    })


@permission_required(
    ('vulntrack.view_asset', 'vulntrack.view_vulnerability'),
    raise_exception=True,
)
def report_csv(request):
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="vulntrack-report.csv"'
    writer = csv.writer(response)
    writer.writerow(['CVE ID', 'Hostname', 'IP address', 'CVSS score', 'Risk', 'Status', 'Assigned to'])
    vulnerabilities = Vulnerability.objects.select_related(
        'asset', 'assigned_to'
    ).order_by('-discovered_date')
    for vulnerability in vulnerabilities.iterator():
        writer.writerow([
            _safe_csv_cell(vulnerability.cve_id),
            _safe_csv_cell(vulnerability.asset.hostname),
            _safe_csv_cell(vulnerability.asset.ip_address),
            vulnerability.cvss_score,
            _safe_csv_cell(vulnerability.get_risk_level_display()),
            _safe_csv_cell(vulnerability.get_status_display()),
            _safe_csv_cell(vulnerability.assigned_to.username if vulnerability.assigned_to else ''),
        ])
    return response


def _safe_csv_cell(value):
    value = str(value)
    if value.startswith(('\t', '\r', '\n')) or value.lstrip(' \t\r\n').startswith(
        ('=', '+', '-', '@')
    ):
        return "'" + value
    return value


@permission_required(
    ('vulntrack.view_asset', 'vulntrack.view_vulnerability'),
    raise_exception=True,
)
def compliance(request):
    total = Vulnerability.objects.count()
    patched = Vulnerability.objects.filter(status='PATCH').count()
    return render(request, 'vulntrack/compliance.html', {
        'active_nav': 'compliance',
        'asset_count': Asset.objects.count(),
        'total': total,
        'patched': patched,
        'open_count': Vulnerability.objects.filter(status='OPEN').count(),
        'accepted': Vulnerability.objects.filter(status='ACCEP').count(),
        'patch_rate': round(patched * 100 / total) if total else 0,
    })


@staff_required
@permission_required('auth.view_user', raise_exception=True)
def users(request):
    return render(request, 'vulntrack/users.html', {
        'active_nav': 'users',
        'users': get_user_model().objects.filter(is_active=True).annotate(
            assigned_count=Count('assigned_vulnerabilities')
        ).order_by('username'),
    })


@staff_required
def settings_page(request):
    return render(request, 'vulntrack/settings_page.html', {
        'active_nav': 'settings',
    })
