from django.contrib.auth.models import Group, Permission
from django.core.management.base import BaseCommand, CommandError


ROLE_PERMISSIONS = {
    'Security Analyst': (
        'add_asset',
        'view_asset',
        'view_vulnerability',
    ),
    'Vulnerability Manager': (
        'add_asset',
        'view_asset',
        'add_vulnerability',
        'change_vulnerability',
        'view_vulnerability',
    ),
}


class Command(BaseCommand):
    help = 'Create or update the standard VulnTrack access groups.'

    def handle(self, *args, **options):
        for role, codenames in ROLE_PERMISSIONS.items():
            permissions = Permission.objects.filter(
                content_type__app_label='vulntrack',
                codename__in=codenames,
            )
            found = set(permissions.values_list('codename', flat=True))
            missing = set(codenames) - found
            if missing:
                raise CommandError(
                    f"Missing permissions for {role}: {', '.join(sorted(missing))}. "
                    'Run migrations before setting up roles.'
                )

            group, created = Group.objects.get_or_create(name=role)
            group.permissions.set(permissions)
            action = 'Created' if created else 'Updated'
            self.stdout.write(self.style.SUCCESS(f'{action} {role} role.'))
