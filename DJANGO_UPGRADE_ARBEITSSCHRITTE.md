# Django-Upgrade: ausgeführte Arbeitsschritte

Stand: 15. November 2026. Ablaufprotokoll zum [Zwischenstand](DJANGO_UPGRADE_ZWISCHENSTAND.md). Befehle dokumentieren bereits ausgeführte Schritte; Dateianpassungen erfolgten im Editor. Zugangsdaten sind ausgelassen.

## 1. Neuen Worktree und Branch erstellt

```bash
cd /root/deterrers
git status --short --branch
git worktree list
git fetch origin
git worktree add -b upgrade/django-neustart /root/deterrers-django-neustart origin/main
cd /root/deterrers-django-neustart
git status --short --branch
git rev-parse HEAD
```

Ergebnis: Branch `upgrade/django-neustart`, Start-Commit `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`. Start-Commit in `DJANGO_UPGRADE_NOTIZEN.md` notiert.

## 2. Eigene Entwicklungsumgebung konfiguriert

| Stelle | Ausgeführte Anpassung / Prüfung |
| --- | --- |
| Compose-Befehle | Projektname `-p django-neustart` festgelegt. |
| `project/docker-compose.dev.yml` | Web-Image auf `deterrers-application:django-neustart` geändert. |
| Dieselbe Datei | Port von `80:80` auf `127.0.0.1:8081:80` geändert. |
| Volume-Pfade | Durch die Assistenz geprüft: `dev-db/default`, `dev-db/postgres`, `dev-logs` zeigen in den neuen Worktree; keine Links auf alte Verzeichnisse. |
| `project/.dev.env` | Datenbank-, Benutzer- und Verbindungswerte ausgefüllt und geprüft; tatsächliche Dienstverbindungen noch offen. |

Änderungen angezeigt:

```bash
cd /root/deterrers-django-neustart
git diff -- project/docker-compose.dev.yml
```

## 3. Release Notes gegen Quellcode geprüft und Befunde gesichert

Mit KI-Agenten: Django 6.0/6.1, 14 Patch-Release-Seiten und Deprecation-Timeline gegen eigenen Code und Konfiguration abgeglichen. Symbolsuche mit `rg`, Python-AST-Auswertung und Lesen der Fundstellen; unabhängige Gegenprüfung durchgeführt. Quellen, Befunde und Prüfumfang stehen im [Audit](docs/django-upgrade-audit/README.md).

Die Assistenz hat ausschließlich die Audit-Unterlagen mit folgenden Befehlen lokal in Git gesichert:

```bash
cd /root/deterrers-django-neustart
git add -- docs/django-upgrade-audit
git diff --cached --check -- docs/django-upgrade-audit
git commit --only -m 'docs: document Django 6.1 upgrade audit' -- docs/django-upgrade-audit
```

Ergebnis: Dokumentations-Commit `d571176`; praktische Anwendungstests noch offen.

## 4. Python-Grundlage angepasst

In `project/application/Dockerfile` und `Dockerfile-supercronic` geändert:

```diff
-FROM python:3.15-slim
+FROM python:3.13-slim
```

Anschließend geprüft:

```bash
cd /root/deterrers-django-neustart
git diff -- project/application/Dockerfile project/application/Dockerfile-supercronic
```

## 5. Web-Image gebaut und geprüft

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml build dev-web

docker run --rm --entrypoint python deterrers-application:django-neustart --version
docker run --rm --entrypoint python deterrers-application:django-neustart -m django --version
docker run --rm --entrypoint python deterrers-application:django-neustart -m pip check
```

Ergebnis: Build erfolgreich; **Python 3.13.18**, **Django 5.2.18**, **No broken requirements found.**

Grundlegende Imports geprüft:

```bash
docker run --rm --entrypoint python deterrers-application:django-neustart -c "
import django
import rest_framework
import django_bootstrap5
import maintenance_mode
import django_python3_ldap
import ldap3
import psycopg
from bluecat_libraries.address_manager.apiv2 import Client
from gvm.protocols.gmp import Gmp
from gvm.connections import SSHConnection
print('Grundlegende Imports erfolgreich.')
"
```

Ergebnis: **Grundlegende Imports erfolgreich.** Es wurden dabei keine Dienstverbindungen aufgebaut.

## 6. Web-Paketstand gespeichert

```bash
cd /root/deterrers-django-neustart
mkdir -p docs/django-upgrade-baseline
docker run --rm --entrypoint python deterrers-application:django-neustart -m pip freeze > docs/django-upgrade-baseline/requirements-web.freeze.txt
cat docs/django-upgrade-baseline/requirements-web.freeze.txt
```

Ergebnis: installierte Paketversionen als Momentaufnahme festgehalten.

## 7. Job-Image gebaut, geprüft und mit Web-Image verglichen

```bash
cd /root/deterrers-django-neustart/project
docker build -f application/Dockerfile-supercronic -t deterrers-supercronic:django-neustart application

docker run --rm --entrypoint python deterrers-supercronic:django-neustart --version
docker run --rm --entrypoint python deterrers-supercronic:django-neustart -m django --version
docker run --rm --entrypoint python deterrers-supercronic:django-neustart -m pip check

cd /root/deterrers-django-neustart
docker run --rm --entrypoint python deterrers-supercronic:django-neustart -m pip freeze > docs/django-upgrade-baseline/requirements-jobs.freeze.txt
diff -u docs/django-upgrade-baseline/requirements-web.freeze.txt docs/django-upgrade-baseline/requirements-jobs.freeze.txt
```

Ergebnis: Build erfolgreich; **Python 3.13.18**, **Django 5.2.18**, **No broken requirements found.** Vergleich ohne Ausgabe: **47 identische Pakete**.

Drei Docker-Hinweise zu alter `ENV`-Schreibweise und `CMD`-Form dokumentiert; Bereinigung offen.

## 8. Paketversionen für weitere Builds festgelegt

```bash
cd /root/deterrers-django-neustart
cp docs/django-upgrade-baseline/requirements-web.freeze.txt project/application/constraints.txt
```

In beiden Dockerfiles den Paketinstallationsblock angepasst:

```dockerfile
COPY ./requirements.txt ./constraints.txt ./
RUN pip install --upgrade pip
RUN pip install -r requirements.txt -c constraints.txt
```

Änderungen geprüft:

```bash
git diff -- project/application/Dockerfile project/application/Dockerfile-supercronic
```

Ergebnis: beide Dockerfiles berücksichtigen dieselben Versionsvorgaben. Die Assistenz hat die Constraints-Datei mit der Momentaufnahme abgeglichen.

## 9. Beide Images mit Constraints erneut gebaut

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml build dev-web
docker build -f application/Dockerfile-supercronic -t deterrers-supercronic:django-neustart application
```

Ergebnis: beide Builds erfolgreich; Installationsschritte mit `-c constraints.txt` ausgeführt.

## 10. Paketstände nach dem Neubau verglichen

```bash
cd /root/deterrers-django-neustart

docker run --rm --entrypoint python deterrers-application:django-neustart -m pip freeze > docs/django-upgrade-baseline/requirements-web.constrained.freeze.txt
docker run --rm --entrypoint python deterrers-supercronic:django-neustart -m pip freeze > docs/django-upgrade-baseline/requirements-jobs.constrained.freeze.txt

diff -u docs/django-upgrade-baseline/requirements-web.freeze.txt docs/django-upgrade-baseline/requirements-web.constrained.freeze.txt
diff -u docs/django-upgrade-baseline/requirements-jobs.freeze.txt docs/django-upgrade-baseline/requirements-jobs.constrained.freeze.txt
```

Ergebnis: beide Vergleiche ohne Ausgabe; **alle 47 Paketversionen unverändert**. Die Assistenz hat die vier Exportdateien zusätzlich direkt abgeglichen. Buildkennungen und Nachweise: [Baseline-Protokoll](docs/django-upgrade-baseline/README.md).

## 11. PostgreSQL-Testcontainer gestartet

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml up -d default postgres
docker compose -p django-neustart -f docker-compose.dev.yml ps
```

`ps` nach der Erstinitialisierung erneut ausgeführt. Ergebnis: `django-neustart-default-1` und `django-neustart-postgres-1` beide **healthy**. Die Django-Verbindungen und Anwendungstabellen sind damit noch nicht geprüft.

## 12. Log-Schreibrechte hergestellt

```bash
docker run --rm --entrypoint id deterrers-application:django-neustart
cd /root/deterrers-django-neustart/project
chown 1000:1000 dev-logs
ls -ldn dev-logs
```

Ergebnis: Containerbenutzer UID/GID **1000:1000**; Logverzeichnis gehört anschließend ebenfalls **1000:1000** und hat Rechte `drwxr-xr-x`.

## 13. Django-Verbindungen und Migrationsstand geprüft

```bash
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py showmigrations --database=default
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py showmigrations --database=vulnerability_mgmt
```

Ergebnis: lesender Django-Zugriff auf beide Datenbanken erfolgreich; alle aufgelisteten Migrationen noch `[ ]`. Für `vulnerability_mgmt` fehlt weiterhin eine eigene Initialmigration. Es wurden keine Migrationen angewendet.

## 14. Fehlende Initialmigration als Vorschau geprüft

```bash
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py makemigrations vulnerability_mgmt --dry-run --verbosity 3
```

Ergebnis: vorgeschlagene `vulnerability_mgmt/migrations/0001_initial.py` mit drei `CreateModel`-Operationen für `HostSilencedVulnerabilities`, `ScanReport` und `Vulnerability`. Felder entsprechen den vorhandenen Modellen; automatisch ergänzte IDs sind `BigAutoField`, `ScanReport` verwendet weiterhin `report_id` als Primärschlüssel. Vorschau unter Django 5.2.18; noch keine Datei geschrieben oder Tabelle angelegt.

## 15. Initialmigration dauerhaft erstellt

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --no-deps --user 0:0 \
  --volume /root/deterrers-django-neustart/project/application/vulnerability_mgmt:/home/app/microservice/vulnerability_mgmt \
  --entrypoint python \
  dev-web manage.py makemigrations vulnerability_mgmt

ls -l application/vulnerability_mgmt/migrations
```

Ergebnis: `0001_initial.py` und `__init__.py` im Worktree gespeichert. Der zusätzliche Volume-Mount ermöglicht die dauerhafte Speicherung; `--user 0:0` die Schreibrechte. Die Assistenz hat die erzeugte Migration mit den drei vorhandenen Modellen abgeglichen. Noch keine Migration angewendet; die Images enthalten die neue Datei erst nach einem Neubau.

## 16. Beide Images mit der neuen Migration gebaut

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml build dev-web

docker build \
  -f application/Dockerfile-supercronic \
  -t deterrers-supercronic:django-neustart \
  application
```

Ergebnis: beide Builds erfolgreich; Anwendungscode einschließlich Migration neu kopiert. Paketinstallation jeweils aus dem Docker-Cache übernommen. Die drei bekannten Dockerfile-Hinweise beim Job-Build bestehen weiter. Noch keine Migration angewendet. Neue Image-IDs im [Baseline-Protokoll](docs/django-upgrade-baseline/README.md) festgehalten.

## 17. Migrationspläne beider Testdatenbanken geprüft

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py migrate --plan --database=default
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py migrate --plan --database=vulnerability_mgmt
```

Ergebnis: beide Pläne erfolgreich ausgegeben; neue `vulnerability_mgmt.0001_initial` mit den drei erwarteten Modellen erkannt. Die Pläne zeigen dieselbe Migrationsliste; der Datenbankrouter steuert bei der Ausführung die tatsächliche Tabellenanlage. Noch keine Migration angewendet.

## 18. Migrationen auf beide Testdatenbanken angewendet

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py migrate --database=default --noinput
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --no-deps --entrypoint python dev-web manage.py migrate --database=vulnerability_mgmt --noinput
```

Ergebnis: beide Migrationsläufe ohne gemeldeten Fehler abgeschlossen; alle aufgeführten Migrationen einschließlich `vulnerability_mgmt.0001_initial` melden `OK`. Der Router kann Tabellenoperationen überspringen und die Migration dennoch als erledigt protokollieren. Die tatsächliche Tabellenverteilung ist deshalb noch zu prüfen.

## 19. Tatsächliche Tabellenverteilung geprüft

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --no-deps --entrypoint python \
  dev-web manage.py shell -c "
from django.db import connections
for alias in ('default', 'vulnerability_mgmt'):
    print('\nDatenbank:', alias)
    for table in sorted(connections[alias].introspection.table_names()):
        print('  ' + table)
"
```

Ergebnis: `default` enthält elf Tabellen für Benutzer, Berechtigungen, Tokens, Administration, Sitzungen und Migrationsprotokoll. `vulnerability_mgmt` enthält ausschließlich die drei Schwachstellentabellen und `django_migrations`. Tabellenverteilung entspricht dem Router; Prüfung war lesend.

## 20. Django-Systemchecks mit beiden Datenbankverbindungen ausgeführt

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --no-deps --entrypoint python \
  dev-web -Wa manage.py check \
  --database=default \
  --database=vulnerability_mgmt
```

Ergebnis: `System check identified no issues (0 silenced).` Trotz aktivierter Warnungsausgabe (`-Wa`) keine Python-Warnungen ausgegeben. Bestätigt die eingebauten Systemchecks; fachliche Abläufe und externe Anbindungen sind weiterhin gesondert zu testen.

## 21. Statische Dateien bereitgestellt

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --no-deps --entrypoint python \
  dev-web manage.py collectstatic --noinput
```

Ergebnis: `178 static files copied to '/home/app/microservice/static'.` Dateien im vorgesehenen `static_volume` bereitgestellt; Schreibzugriff erfolgreich. Die Auslieferung im Browser ist noch zu prüfen.

## 22. Lokales Administratorkonto angelegt

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --no-deps --entrypoint python \
  dev-web manage.py createsuperuser --database=default --noinput
```

Ergebnis: `Superuser created successfully.` Lokales Administratorkonto in der Testdatenbank `default` mit den vorhandenen `DJANGO_SUPERUSER_*`-Werten angelegt. Tatsächliche Anmeldung und LDAP-Anbindung noch nicht geprüft.

## 23. Webcontainer mit normalem Startskript gestartet

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml up -d dev-web
docker compose -p django-neustart -f docker-compose.dev.yml ps
docker compose -p django-neustart -f docker-compose.dev.yml logs --tail=150 dev-web
```

Ergebnis: beide Datenbankcontainer `healthy`; Webcontainer unmittelbar nach Start `Up`, Portzuordnung `127.0.0.1:8081->80/tcp`. Der erste Logabruf lieferte noch keine Startmeldungen. Vollständiger Django-Start und HTTP-Erreichbarkeit sind damit noch nicht bestätigt.

## 24. Django-Start und HTTP-Erreichbarkeit bestätigt

```bash
cd /root/deterrers-django-neustart/project
curl --max-time 10 -sS -o /dev/null \
  -w 'HTTP-Status: %{http_code}\n' \
  http://127.0.0.1:8081/login/
docker compose -p django-neustart -f docker-compose.dev.yml logs --tail=150 dev-web
```

Ergebnis: `HTTP-Status: 200`; Logs bestätigen Entwicklungsserver mit Django 5.2.18 und erfolgreichen `GET /login/`. Beide Datenbanken melden `No migrations to apply`; 178 statische Dateien unverändert. Die erneute Kontoanlage meldet erwartbar einen vorhandenen Benutzernamen; das Startskript setzt danach fort (`|| true`).

Die zusätzlichen Prüfungen mit `check --deploy` melden fünf Entwicklungswarnungen: `security.W004`, `W008`, `W012`, `W016`, `W018` zu HTTPS/HSTS, sicheren Cookies und Debug-Modus. Sie passen zu `DEV_MODE=True` und `DJANGO_DEBUG=True`; normale Systemchecks weiterhin ohne Befund. Anmeldung, Browserdarstellung und tatsächliche Dienstanbindungen noch nicht bestätigt.

## 25. Browserzugriff über VS Code Remote SSH hergestellt

Manuell im mit VM305 verbundenen VS-Code-Fenster:

1. Mit `F1` die Befehlspalette geöffnet und `Forward a Port` gewählt.
2. Port `8081` der VM weitergeleitet.
3. Die angezeigte lokale Adresse im Browser mit dem Pfad `/login/` geöffnet.

Ergebnis: Nutzer bestätigt, dass Loginformular und Gestaltung angezeigt werden. Anmeldung noch nicht bestätigt; keine vollständige Einzelprüfung aller statischen Dateien.

## 26. Admin-Anmeldung und Benutzerliste geprüft

Manuell im Browser:

1. Bei unveränderter lokaler Adresse den Pfad `/admin/` geöffnet.
2. Mit dem zuvor angelegten Administratorkonto angemeldet.
3. `Users` geöffnet.

Ergebnis: Nutzer bestätigt erfolgreiche Anmeldung und sichtbare Benutzerliste mit genau einem Konto (`deterrers-admin`). Anmeldung bleibt beim Seitenwechsel erhalten. Verwendetes Authentifizierungsbackend, Abmeldung und LDAP-Anbindung noch nicht gesondert geprüft.

## 27. Anmeldeweg der Admin-Sitzung nachgewiesen

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml exec dev-web \
  python manage.py shell -c "
from django.contrib.auth import get_user_model, SESSION_KEY, BACKEND_SESSION_KEY
from django.contrib.sessions.models import Session
from django.utils import timezone

user = get_user_model().objects.using('default').get(username='deterrers-admin')
for session in Session.objects.using('default').filter(expire_date__gt=timezone.now()):
    data = session.get_decoded()
    if data.get(SESSION_KEY) == str(user.pk):
        print('Anmeldeweg:', data.get(BACKEND_SESSION_KEY))
"
```

Ergebnis: `Anmeldeweg: django.contrib.auth.backends.ModelBackend`. Die gespeicherte Sitzung bestätigt die Anmeldung über die lokale Benutzerdatenbank. Prüfung war lesend; daraus folgt noch kein Nachweis der LDAP-Anbindung.

## 28. Abmeldung und Zugriffsschutz der Benutzerverwaltung geprüft

Manuell im Browser:

1. In der Django-Verwaltung `Log out` gewählt.
2. Anschließend direkt `/admin/user/myuser/` aufgerufen.
3. Nach Weiterleitung zur Anmeldung erneut mit dem Administratorkonto angemeldet.

Ergebnis: Nutzer bestätigt Weiterleitung zum Anmeldeformular statt Anzeige der Benutzerliste sowie erfolgreiche erneute Anmeldung. Abmeldung und Schutz dieser Admin-Seite für abgemeldete Benutzer funktionieren. Rollenberechtigungen und die anwendungseigenen Anmelde-/Abmeldeabläufe sind separat zu prüfen.

## 29. Anmeldung über das DETERRERS-Formular geprüft

Manuell im Browser:

1. Lokales Administratorkonto über `Log out` abgemeldet.
2. `/login/?next=/hostadmin/about/` geöffnet.
3. Mit dem regulären LDAP-Konto angemeldet.

Ergebnis: Nutzer bestätigt erfolgreiche Anmeldung und Anzeige `User: pmaskanakis` auf der DETERRERS-About-Seite. Formular, Weiterleitung und Anzeige der angemeldeten Identität funktionieren. Das für diese Sitzung tatsächlich verwendete Backend ist noch auszulesen.

## 30. LDAP-Anmeldeweg anhand der Sitzung bestätigt

```bash
cd /root/deterrers-django-neustart/project
docker compose -p django-neustart -f docker-compose.dev.yml exec dev-web \
  python manage.py shell -c "
from django.contrib.auth import get_user_model, SESSION_KEY, BACKEND_SESSION_KEY
from django.contrib.sessions.models import Session
from django.utils import timezone

user = get_user_model().objects.using('default').get(username='pmaskanakis')
for session in Session.objects.using('default').filter(expire_date__gt=timezone.now()):
    data = session.get_decoded()
    if data.get(SESSION_KEY) == str(user.pk):
        print('Anmeldeweg:', data.get(BACKEND_SESSION_KEY))
"
```

Ergebnis: `Anmeldeweg: django_python3_ldap.auth.LDAPBackend`. Erfolgreiche LDAP-Anmeldung für `pmaskanakis` im aktuellen Testaufbau nachgewiesen. Sitzungsprüfung war lesend; Rollenberechtigungen und weitere LDAP-Testfälle bleiben gesondert zu prüfen.

## 31. DETERRERS-Abmeldung und Schutz der Hostliste geprüft

Manuell im Browser:

1. Auf der About-Seite `Logout` gewählt.
2. Weiterleitung zur Anmeldeseite und Meldung `You are successfully logged out.` geprüft.
3. Abgemeldet direkt `/hostadmin/hosts/` aufgerufen.
4. Nach Weiterleitung zur Anmeldung über `/login/?next=/hostadmin/about/` erneut mit dem regulären Konto angemeldet.

Ergebnis: Nutzer bestätigt Erfolgsmeldung, Weiterleitung der geschützten Hostliste zur Anmeldung und erfolgreiche erneute Anmeldung. Anwendungseigene Abmeldeansicht und Schutz dieses Aufrufs für abgemeldete Benutzer funktionieren.
