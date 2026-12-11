# VulnTrack Enterprise

VulnTrack is a Django MVP for maintaining an asset inventory and associating CVE findings with CVSS-based risk levels. Its pages follow the supplied [UI mockup](docs/mockup.jpg) and connect inventory, vulnerability management, reporting, and compliance views.

## Hosted app

The deployed app is available at [https://vulntrack-212323781011.us-central1.run.app/login/](https://vulntrack-212323781011.us-central1.run.app/login/). Access requires an account created and assigned by an administrator; sign-in is not public.

## MVP features

- Register assets with a unique hostname, IP address, OS version, and department.
- Associate correctly formatted CVE IDs and CVSS scores (0–10) with assets. The application calculates Low, Medium, High, or Critical risk on save.
- Search and filter assets and vulnerabilities; update finding status and assign a user.
- View dashboard and compliance summaries and export a current vulnerability snapshot as CSV.
- Authenticate with Django accounts and enforce model permissions for read, create, and update actions.

## Authentication and roles

There is no public registration. An administrator creates accounts and assigns one of the groups installed by `python manage.py setup_roles`:

- **Security Analyst**: view assets/findings and register assets.
- **Vulnerability Manager**: analyst access plus create and update findings (including assignment and status changes).
- **Administrator**: Django staff/superuser access for account, group, and application administration.

Unauthenticated requests are redirected to sign-in; authenticated users lacking the required permission receive HTTP 403. Users and settings pages are staff-only. Create groups after migrations, then use Django Admin to provision users and assign groups.

## Run locally

Requires Python 3.11 and the dependencies in `requirements.txt`. On Windows, use the `py -3.11` launcher shown below; an unqualified `python` may select another installed version.

To run a local copy, clone the repository and enter its folder first. This creates a separate development environment; it does not connect to the hosted app or its database.

```powershell
git clone https://github.com/danieleyimin/CYBR8470-01-Project.git
Set-Location CYBR8470-01-Project
py -3.11 -m pip install --upgrade pip
py -3.11 -m pip install -r requirements.txt
$env:DJANGO_DEBUG = "true"
$env:DJANGO_SECRET_KEY = py -3.11 -c "import secrets; print(secrets.token_urlsafe(64))"
py -3.11 manage.py migrate
py -3.11 manage.py setup_roles
py -3.11 manage.py seed_demo_data
py -3.11 manage.py createsuperuser
py -3.11 manage.py runserver
```

`seed_demo_data` is optional and repeatable; it adds sample assets with a `demo-` prefix and sample CVE findings without overwriting conflicting records. Open http://127.0.0.1:8080 and sign in with the superuser you created. Pass an explicit address such as `127.0.0.1:8081` to use another port. The local configuration uses SQLite, separate from the hosted database. For real deployments, set a randomly generated `DJANGO_SECRET_KEY`, `DJANGO_DEBUG=false`, and explicit `DJANGO_ALLOWED_HOSTS`; do not use the example development key.

## Run with Docker Compose

Copy `.env.example` to `.env` and replace both placeholder secrets with unique random values. The example runs the Django development server for local HTTP use:

```powershell
Copy-Item .env.example .env
docker compose up --build -d
docker compose exec django python manage.py createsuperuser
```

Compose waits for PostgreSQL, runs migrations and installs the standard groups at startup, then binds the application to loopback at [http://localhost:9000](http://localhost:9000). With `DJANGO_DEBUG=true`, it uses Django’s development server. With `DJANGO_DEBUG=false`, it uses Gunicorn and WhiteNoise. Keep the loopback binding and place a trusted TLS reverse proxy in front of the service for deployment. The `.env` file is excluded from Git and the Docker build context.

For deployment outside Compose, run migrations, `python manage.py setup_roles`, and `python manage.py collectstatic --noinput` as release steps before starting Gunicorn. Set `DJANGO_DEBUG=false`, configure the real hostnames and CSRF trusted origins, provide unique secret/database passwords, and terminate TLS at a trusted reverse proxy. Secure cookies, HTTPS redirects, and root-domain HSTS are enabled by default when debug is off. HSTS subdomain inclusion and preload remain opt-in because they require every affected hostname to use HTTPS. Set `DJANGO_TRUST_PROXY_SSL_HEADER=true` only when the trusted proxy overwrites `X-Forwarded-Proto`; never trust that header directly from untrusted clients. Configure the proxy and HSTS policy for the target domain before public exposure.

## Tests and CI

Run the application checks and tests locally:

```powershell
$env:DJANGO_DEBUG = "true"
$env:DJANGO_SECRET_KEY = py -3.11 -c "import secrets; print(secrets.token_urlsafe(64))"
py -3.11 manage.py check
py -3.11 manage.py makemigrations --check --dry-run
py -3.11 manage.py test
```

GitHub Actions runs these checks and the test suite for pushes to `main`/`master`, pull requests, and manual dispatches. Tests cover validation, risk classification, SQL-injection-shaped search input, authentication, permission denials, CSRF, group setup, and report escaping.

## Security safeguards and limitations

- Search/filter queries use Django ORM lookups; user input is never concatenated into SQL. Django templates autoescape output, forms validate server-side, state-changing endpoints require POST and CSRF tokens, and redirects are restricted to the current host.
- Login, model permissions, admin/staff checks, protected secrets, secure cookie defaults, security headers, HTTPS deployment settings, and formula-safe CSV output provide MVP safeguards.
- No external CVE feed/scanner integration, alerting, historical report snapshots, asset edit/delete workflow, self-service registration/password reset, MFA, audit log, or login rate limiting is included. Accounts and role assignment are administrator-managed; production should add monitoring and edge-level authentication rate limits.
- Role permissions are organization-wide; department-specific row-level access is not implemented.
- Django Admin is the current account/group management interface. Keep it private to trusted administrators, use strong unique passwords, and deploy behind HTTPS.
