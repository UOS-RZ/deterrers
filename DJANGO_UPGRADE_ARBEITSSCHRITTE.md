# Django-Upgrade: ausgeführte Arbeitsschritte

Stand: 16. November 2026. Ablaufprotokoll zum [Zwischenstand](DJANGO_UPGRADE_ZWISCHENSTAND.md). Befehle dokumentieren bereits ausgeführte Schritte; Dateianpassungen erfolgten im Editor. Zugangsdaten sind ausgelassen.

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

## 32. Vorbereiteten Ausgangsstand in Git gesichert

Am 16. November 2026 die bisherigen Vorbereitungen gezielt für einen lokalen Commit ausgewählt:

```bash
cd /root/deterrers-django-neustart

git add -- \
  project/application/Dockerfile \
  project/application/Dockerfile-supercronic \
  project/application/constraints.txt \
  project/application/vulnerability_mgmt/migrations/0001_initial.py \
  project/application/vulnerability_mgmt/migrations/__init__.py \
  project/docker-compose.dev.yml \
  DJANGO_UPGRADE_ZWISCHENSTAND.md \
  DJANGO_UPGRADE_ARBEITSSCHRITTE.md \
  DJANGO_UPGRADE_NOTIZEN.md \
  docs/django-upgrade-baseline

git diff --cached --stat
git diff --cached --check && git commit -m "chore: establish Django 5.2 upgrade baseline"
git status --short
git log -1 --oneline
```

Ergebnis: Nutzer-Ausgabe bestätigt Commit **`4363819`** (`chore: establish Django 5.2 upgrade baseline`), 14 Dateien mit 869 hinzugefügten und acht entfernten Zeilen. Commit und Dateiauswahl zusätzlich direkt mit Git geprüft. Gesichert sind Python-/Build-Anpassungen, Constraints, neue Initialmigration, lokale Compose-Anpassung und bisherige Dokumentation.

`.dev.env` bleibt lokal geändert; `project/dev-db/default/` und `project/dev-db/postgres/` werden beim Nutzer als ungetrackt angezeigt. Diese Dateien und Datenverzeichnisse sind nicht im Commit enthalten. Docker-Images und Datenbankinhalte wurden durch den Git-Commit nicht gesichert oder geändert. Django steht zu diesem Zeitpunkt weiterhin auf **5.2.18**. Der Dokumentationsnachtrag zu diesem Schritt entstand nach dem Commit.

## 33. Bisherige Images, Testdatenbanken und Konfiguration gesichert

Am 16. November 2026 folgende Sicherung vor dem Versionswechsel ausgeführt:

```bash
cd /root/deterrers-django-neustart

(
  set -e
  umask 077

  backup_dir="/root/deterrers-django-backups/baseline-4363819-$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$backup_dir"
  cp project/.dev.env "$backup_dir/dev.env"

  docker image tag \
    deterrers-application:django-neustart \
    deterrers-application:django-baseline-5.2.18

  docker image tag \
    deterrers-supercronic:django-neustart \
    deterrers-supercronic:django-baseline-5.2.18

  docker compose -p django-neustart -f project/docker-compose.dev.yml stop dev-web

  docker compose -p django-neustart -f project/docker-compose.dev.yml exec -T default \
    sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
    > "$backup_dir/default.dump"

  docker compose -p django-neustart -f project/docker-compose.dev.yml exec -T postgres \
    sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
    > "$backup_dir/vulnerability_mgmt.dump"

  docker compose -p django-neustart -f project/docker-compose.dev.yml exec -T default \
    pg_restore --list < "$backup_dir/default.dump" > /dev/null

  docker compose -p django-neustart -f project/docker-compose.dev.yml exec -T postgres \
    pg_restore --list < "$backup_dir/vulnerability_mgmt.dump" > /dev/null

  docker image inspect --format '{{.Id}} {{.RepoTags}}' \
    deterrers-application:django-baseline-5.2.18 \
    deterrers-supercronic:django-baseline-5.2.18

  ls -lh "$backup_dir"
  printf 'Sicherung abgeschlossen: %s\n' "$backup_dir"
)
```

Nutzer-Ausgabe bestätigt den Abschluss des Blocks und folgende Ergebnisse:

- Test-Webcontainer `django-neustart-dev-web-1` angehalten; beide Datenbankcontainer für die Exporte weiter genutzt.
- Web-Image unter zusätzlichem Tag `deterrers-application:django-baseline-5.2.18` bewahrt: `sha256:f25bf8c83b1a287c08d0db8549b33ce6e1c26bed899149cce9f4dec40be85139`.
- Job-Image unter zusätzlichem Tag `deterrers-supercronic:django-baseline-5.2.18` bewahrt: `sha256:8e285b3e510bc2539dd67a6d908d2c3ca1a4ee4afc40688075a4a9d883ca8fb2`.
- Sicherungsverzeichnis: `/root/deterrers-django-backups/baseline-4363819-20261116-103317`.
- Dort `default.dump` (angezeigt: 34K), `vulnerability_mgmt.dump` (9.2K) und `dev.env` (2.6K) vorhanden; Dateirechte jeweils `0600` (`-rw-------`).
- Beide `pg_dump`-Exporte und das Lesen der Archivverzeichnisse mit `pg_restore --list` ohne gemeldeten Fehler abgeschlossen. Eine tatsächliche Rücksicherung wurde nicht ausgeführt.

Quellcode und Paketvorgaben zu diesem Zeitpunkt unverändert; Django weiterhin **5.2.18**. Der Test-Webcontainer wurde nach der Sicherung noch nicht wieder gestartet.

## 34. Django auf 6.0.10 gesetzt und beide Images gebaut

Am 16. November 2026 im Editor den Django-Eintrag in beiden Dateien geändert:

```diff
# project/application/requirements.txt
-Django == 5.2.18
+Django == 6.0.10

# project/application/constraints.txt
-Django==5.2.18
+Django==6.0.10
```

Danach Änderungen geprüft, Web- und Job-Image neu gebaut und die installierten Versionen sowie Paketabhängigkeiten geprüft:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  git diff --check -- project/application/requirements.txt project/application/constraints.txt
  git diff -- project/application/requirements.txt project/application/constraints.txt

  docker compose -p django-neustart -f project/docker-compose.dev.yml build dev-web

  docker build \
    -f project/application/Dockerfile-supercronic \
    -t deterrers-supercronic:django-neustart \
    project/application

  for upgrade_image in \
    deterrers-application:django-neustart \
    deterrers-supercronic:django-neustart
  do
    printf '\nImage: %s\n' "$upgrade_image"

    docker run --rm --entrypoint python "$upgrade_image" \
      -c 'import django, platform; print("Python:", platform.python_version()); print("Django:", django.get_version())'

    docker run --rm --entrypoint python "$upgrade_image" -m pip check
  done
)
```

Ergebnisse laut übermittelter Build- und Prüfausgabe:

- Beide Builds erfolgreich; Paketinstallation mit `requirements.txt` und `constraints.txt` ausgeführt. Die Dateiunterschiede wurden zusätzlich direkt geprüft: jeweils ausschließlich der Django-Eintrag geändert.
- In beiden Images **Python 3.13.18**, **Django 6.0.10** und `No broken requirements found.` bestätigt.
- Web-Image `deterrers-application:django-neustart`: `sha256:cb02435871bcdffd10694f814322f1210c80366417c327cc360b5df9456fb45a`.
- Job-Image `deterrers-supercronic:django-neustart`: `sha256:2abfc2f489d9128c5f92e37a7fbc1597a614e0886a5c9e9a7443e631ffa784fc`.
- Aufgelöstes Python-Basis-Image für beide Builds unverändert gegenüber dem Ausgangsstand: `python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90`.
- Beim Job-Build weiterhin die drei bekannten Hinweise: zweimal `LegacyKeyValueFormat` für `ENV`, einmal `JSONArgsRecommended` für `CMD`. Beide Builds dennoch erfolgreich.

Die Prüfbefehle haben das normale Entrypoint-Skript umgangen. Der Test-Webcontainer ist weiterhin angehalten; unter Django 6.0.10 wurden noch keine Anwendungs-/Datenbankchecks, Migrationen oder fachlichen Tests ausgeführt und keine Hintergrundjobs gestartet. Die erfolgreichen Builds und `pip check` bestätigen den Paketstand, noch keinen erfolgreichen Anwendungsbetrieb unter 6.0.10.

## 35. Django-Systemchecks und Migrationsstand unter 6.0.10 geprüft

Am 16. November 2026 folgende Prüfungen mit dem neuen Web-Image ausgeführt; `-Wa` aktiviert die Ausgabe von Python-Warnungen:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py check \
    --database=default --database=vulnerability_mgmt

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py makemigrations --check --dry-run

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py migrate --plan --database=default

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py migrate --plan --database=vulnerability_mgmt
)
```

Nutzer-Ausgabe bestätigt:

- Systemchecks: `System check identified no issues (0 silenced).`
- Vergleich von Modellen und Migrationen: `No changes detected`.
- Migrationspläne für `default` und `vulnerability_mgmt`: jeweils `No planned migration operations.`
- Keine Python-Warnungen in der übermittelten Ausgabe.

Alle vier Prüfungen mit Django 6.0.10 abgeschlossen. Keine Migrationsdateien erzeugt und keine Schemaänderungen angewendet. Das normale Startskript wurde umgangen; Webserver und Hintergrundjobs wurden durch diese Befehle nicht gestartet. Fachliche Funktionsprüfungen stehen noch aus.

## 36. Webanwendung mit Django 6.0.10 gestartet und HTTP-Zugriffe geprüft

Am 16. November 2026 den Webcontainer mit dem neuen Image neu erstellt und folgende Prüfungen ausgeführt:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  docker compose -p django-neustart -f project/docker-compose.dev.yml \
    up -d --no-deps --force-recreate dev-web

  curl --retry 15 --retry-delay 1 --retry-all-errors \
    --max-time 5 --fail --silent --show-error \
    -o /dev/null -w 'Login: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/login/

  curl --max-time 10 --silent --show-error \
    -o /dev/null -w 'Stylesheet: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/static/css/styles.css

  curl --max-time 10 --silent --show-error \
    -o /dev/null \
    -w 'Hostliste ohne Anmeldung: HTTP %{http_code}; Ziel: %{redirect_url}\n' \
    http://127.0.0.1:8081/hostadmin/hosts/

  curl --max-time 10 --silent --show-error \
    -o /dev/null -w 'API ohne Token: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/hostadmin/api/hosts/

  docker compose -p django-neustart -f project/docker-compose.dev.yml \
    logs --tail=100 dev-web
)
```

Nutzer-Ausgabe bestätigt:

- Container `django-neustart-dev-web-1` neu erstellt und gestartet; Logs bestätigen Entwicklungsserver mit **Django 6.0.10** und gewöhnliche Systemchecks ohne Befund.
- Login `/login/`: **HTTP 200**. Stylesheet `/static/css/styles.css`: **HTTP 200**.
- Geschützte Hostliste ohne Anmeldung: **HTTP 302**, Ziel `http://127.0.0.1:8081/login/?next=/hostadmin/hosts/`.
- API `/hostadmin/api/hosts/` ohne Token: **HTTP 401**; die zugehörige `Unauthorized`-Logmeldung entspricht dem erwarteten verweigerten Zugriff.
- Startskript meldet für beide Datenbanken `No migrations to apply.`; keine neuen Migrationen angewendet.
- `collectstatic`: **157 Dateien kopiert, 24 unverändert**.
- Deployment-Check meldet die fünf bereits unter Django 5.2.18 erfassten Entwicklungswarnungen `security.W004`, `W008`, `W012`, `W016`, `W018`.
- Erneute Superuser-Anlage meldet `That username is already taken.`; bestehendes Konto bleibt erhalten, Startskript setzt wie vorgesehen mit `|| true` fort.

Während der Startphase meldete `curl` zunächst Verbindungsabbrüche (`Connection reset by peer`); die eingebauten Wiederholungen endeten mit HTTP 200. Die anschließenden Aufrufe waren erfolgreich. Die Ausgabe enthält keinen neuen Traceback. Erfolgreiche Anmeldung, authentifizierte Fachabläufe und Hintergrundjobs sind damit noch nicht geprüft.

Beim anschließenden Browserversuch meldet der Nutzer einen dauerhaft ladenden, leeren Aufruf von `http://127.0.0.1:8081/`. Lesende Nachprüfung direkt auf der VM bestätigt: Webcontainer läuft, beide PostgreSQL-Container sind `healthy`, Port `127.0.0.1:8081` lauscht. `/login/` und `/hostadmin/about/` liefern jeweils HTTP 200 in rund fünf Millisekunden. Der Startseitenaufruf ohne Sitzung mit `curl --location` endet nach zwei Weiterleitungen ebenfalls mit HTTP 200 auf `/login/?next=/hostadmin/`. Die Ursache des Browser-/Weiterleitungsproblems ist noch nicht geklärt; keine Konfiguration geändert.

## 37. Portweiterleitung erneuert und Anmeldung unter Django 6.0.10 geprüft

Am 16. November 2026 im mit VM305 verbundenen VS-Code-Fenster die bisherige Weiterleitung von Port `8081` beendet und erneut eingerichtet. Anschließend die Anwendung im Browser geöffnet und mit dem regulären Konto `pmaskanakis` angemeldet.

Ergebnis: Nutzer bestätigt wiederhergestellten Browserzugriff und erfolgreiche Anmeldung. Als Ursache wird eine noch vom Vortag bestehende Portweiterleitung vermutet. Es war keine Änderung an Django, Anwendungscode oder Containerkonfiguration erforderlich. Das für die neue Sitzung verwendete Authentifizierungsbackend wurde nicht erneut ausgelesen; unter Django 5.2.18 war für dieses Konto bereits `LDAPBackend` nachgewiesen (Schritt 30). Abmeldung und lokale Admin-Anmeldung unter Django 6.0.10 sind noch nicht bestätigt.

## 38. Host-Admin-Zuordnung und Anmelde-/Abmeldeabläufe unter 6.0.10 geprüft

Am 16. November 2026 manuell im Browser unter `http://localhost:8081` ausgeführt:

1. Eine Admin-Zuordnung von einem Host entfernt.
2. Aus der DETERRERS-Oberfläche unter `/hostadmin/` abgemeldet.
3. Unter `/admin/` mit dem lokalen Administratorkonto angemeldet.
4. Aus der Django-Administration wieder abgemeldet; Weiterleitung nach `/login/` geprüft.

Ergebnis: Nutzer bestätigt, dass alle vier Abläufe funktioniert haben. Damit sind unter Django 6.0.10 neben der regulären Anmeldung aus Schritt 37 auch lokale Admin-Anmeldung, beide Abmeldeabläufe und ein schreibender Host-Ablauf manuell geprüft. Das Entfernen betrifft die Zuordnung zum Host, keine Löschung eines Benutzerkontos. Eine zusätzliche unabhängige Kontrolle der gespeicherten IPAM-Zuordnung wurde nicht übermittelt. Weitergehende Rollen-/API-Prüfungen und Scannerverarbeitung bleiben offen.

## 39. Geprüften 6.0.10-Stand vor dem nächsten Versionswechsel gesichert

Am 16. November 2026 Quellstand und Dokumentation lokal committed und beide bestehenden Images zusätzlich markiert:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  git add -- \
    project/application/requirements.txt \
    project/application/constraints.txt \
    DJANGO_UPGRADE_ZWISCHENSTAND.md \
    DJANGO_UPGRADE_ARBEITSSCHRITTE.md

  git diff --cached --check
  git commit -m "chore: upgrade Django to 6.0.10"

  for checkpoint_image in deterrers-application deterrers-supercronic
  do
    docker image tag \
      "${checkpoint_image}:django-neustart" \
      "${checkpoint_image}:django-6.0.10"
  done
)
```

Ergebnis: Nutzer-Ausgabe bestätigt Commit **`825e890`** (`chore: upgrade Django to 6.0.10`), vier Dateien mit 266 hinzugefügten und acht entfernten Zeilen. Commit zusätzlich direkt mit Git geprüft. Die beiden Tag-Befehle wurden ohne gemeldeten Fehler abgeschlossen; die bisherigen Images sind unter `deterrers-application:django-6.0.10` und `deterrers-supercronic:django-6.0.10` bewahrt. Der Dokumentationsnachtrag zu diesem Schritt entstand nach dem Commit.

## 40. Django auf 6.1.3 gesetzt und beide Images gebaut

Am 16. November 2026 die Paketvorgaben im Editor geändert:

```diff
# project/application/requirements.txt
-Django == 6.0.10
+Django == 6.1.3

# project/application/constraints.txt
-Django==6.0.10
+Django==6.1.3
```

Beim ersten Versuch enthielt die erste Zeile von `requirements.txt` versehentlich `Django == Django == 6.1.3`. Der Web-Build brach bei `pip install` mit `Invalid requirement` ab; durch `set -e` wurden Job-Build und Versionsprüfungen in diesem Durchlauf nicht ausgeführt. Den Eintrag auf `Django == 6.1.3` korrigiert und den gesamten folgenden Block erneut ausgeführt:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  git diff --check -- project/application/requirements.txt project/application/constraints.txt
  git diff -- project/application/requirements.txt project/application/constraints.txt

  docker compose -p django-neustart -f project/docker-compose.dev.yml build dev-web

  docker build \
    -f project/application/Dockerfile-supercronic \
    -t deterrers-supercronic:django-neustart \
    project/application

  for upgrade_image in \
    deterrers-application:django-neustart \
    deterrers-supercronic:django-neustart
  do
    printf '\nImage: %s\n' "$upgrade_image"

    docker run --rm --entrypoint python "$upgrade_image" \
      -c 'import django, platform; print("Python:", platform.python_version()); print("Django:", django.get_version())'

    docker run --rm --entrypoint python "$upgrade_image" -m pip check
  done
)
```

Ergebnisse laut übermittelter Ausgabe:

- Beide Builds erfolgreich; in beiden Images **Python 3.13.18**, **Django 6.1.3** und `No broken requirements found.` bestätigt.
- Aktuelle Dateiunterschiede zusätzlich direkt geprüft: in beiden Paketdateien ausschließlich der Django-Eintrag von 6.0.10 auf 6.1.3 geändert.
- Web-Image `deterrers-application:django-neustart`: `sha256:3c8d766d5f927079f135bfb415da60cc3a218efb8a323fe7f386ffe77a2fd9ed`.
- Job-Image `deterrers-supercronic:django-neustart`: `sha256:4cb2527319b44d93459ef45df9b3a3f62b34710619c15fcaf9f8fb17d4d27088`.
- Aufgelöstes Python-Basis-Image weiterhin `python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90`.
- Beim Job-Build weiterhin zwei Hinweise `LegacyKeyValueFormat` für `ENV` und ein Hinweis `JSONArgsRecommended` für `CMD`; kein Build-Abbruch.

Die Versionsprüfungen umgehen das normale Startskript. Der bestehende Webcontainer wurde durch diese Befehle nicht ersetzt und verwendet weiterhin Django 6.0.10. Unter 6.1.3 wurden noch keine Django-/Datenbankchecks, Migrationen oder fachlichen Tests ausgeführt und keine Hintergrundjobs gestartet.

## 41. Systemchecks, Migrationsstand und Deployment-Check unter 6.1.3 geprüft

Am 16. November 2026 mit dem neuen Web-Image ausgeführt:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py check \
    --database=default --database=vulnerability_mgmt

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py makemigrations --check --dry-run

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py migrate --plan --database=default

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py migrate --plan --database=vulnerability_mgmt

  docker compose -p django-neustart -f project/docker-compose.dev.yml run \
    --rm --no-deps --entrypoint python \
    dev-web -Wa manage.py check --deploy \
    --database=default --database=vulnerability_mgmt
)
```

Nutzer-Ausgabe bestätigt:

- Gewöhnliche Systemchecks: `System check identified no issues (0 silenced).`
- Vergleich von Modellen und Migrationen: `No changes detected`.
- Migrationspläne für beide Datenbanken: jeweils `No planned migration operations.`
- Deployment-Check mit den fünf bekannten Entwicklungswarnungen `security.W004`, `W008`, `W012`, `W016`, `W018`; keine zusätzlichen Systemcheck-Fehler und kein `mail.E001` in dieser Konfiguration.
- Bei allen fünf Aufrufen mit `-Wa`: `RemovedInDjango2028Warning: The EMAIL_BACKEND setting is deprecated. Migrate to MAILERS before Django 2028.`

Die [offizielle Maildokumentation](https://docs.djangoproject.com/en/6.1/topics/email/#migrating-email-to-mailers) bestätigt die übergangsweise Unterstützung der bisherigen Mailkonfiguration bis Django 2028. Die Warnung verhindert den Anwendungsstart mit 6.1.3 nicht. Mailkonfiguration unverändert; keine Migrationen erzeugt oder angewendet. Das normale Startskript wurde umgangen und der laufende 6.0.10-Webcontainer noch nicht ersetzt.

## 42. Webanwendung mit Django 6.1.3 gestartet und HTTP-Zugriffe geprüft

Am 16. November 2026 den Webcontainer durch das neue Image ersetzt und die bisherigen HTTP-Prüfungen wiederholt:

```bash
cd /root/deterrers-django-neustart

(
  set -e

  docker compose -p django-neustart -f project/docker-compose.dev.yml \
    up -d --no-deps --force-recreate dev-web

  curl --retry 15 --retry-delay 1 --retry-all-errors \
    --max-time 5 --fail --silent --show-error \
    -o /dev/null -w 'Login: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/login/

  curl --max-time 10 --silent --show-error \
    -o /dev/null -w 'Stylesheet: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/static/css/styles.css

  curl --max-time 10 --silent --show-error \
    -o /dev/null \
    -w 'Hostliste ohne Anmeldung: HTTP %{http_code}; Ziel: %{redirect_url}\n' \
    http://127.0.0.1:8081/hostadmin/hosts/

  curl --max-time 10 --silent --show-error \
    -o /dev/null -w 'API ohne Token: HTTP %{http_code}\n' \
    http://127.0.0.1:8081/hostadmin/api/hosts/

  docker compose -p django-neustart -f project/docker-compose.dev.yml \
    logs --tail=100 dev-web
)
```

Nutzer-Ausgabe bestätigt:

- Entwicklungsserver mit **Django 6.1.3** gestartet; gewöhnliche Systemchecks ohne Befund.
- Login und Stylesheet: jeweils **HTTP 200**.
- Hostliste ohne Anmeldung: **HTTP 302** nach `/login/?next=/hostadmin/hosts/`.
- API ohne Token: **HTTP 401**; zugehörige `Unauthorized`-Logmeldung erwartbar.
- Beide Datenbanken: `No migrations to apply.`
- `collectstatic`: **157 Dateien kopiert, 24 unverändert**.
- Die fünf bekannten Entwicklungswarnungen bestehen weiter. Erneute Superuser-Anlage meldet den vorhandenen Benutzernamen; Startskript setzt wie vorgesehen fort.

Der Zielstand läuft damit im Test-Webcontainer. Die in Schritt 41 mit `-Wa` erfasste Mail-Deprecation wurde durch den Neustart nicht behoben. Hintergrundjobs wurden nicht gestartet.

## 43. Anmeldung, Host-Admin-Zuordnung und Abmeldung unter 6.1.3 geprüft

Am 16. November 2026 manuell im Browser geprüft:

1. Reguläre Anmeldung an DETERRERS.
2. Zugriff auf einen Host und Entfernen einer Admin-Zuordnung. Erfolgsmeldung: `Admin 'debenz' removed from host.`
3. Abmeldung aus DETERRERS.
4. Lokale Admin-Anmeldung unter `/admin/` und anschließende Abmeldung; Rückkehr zu `http://localhost:8081/login/`.

Ergebnis: Nutzer bestätigt alle Abläufe unter Django 6.1.3. Damit funktionieren auch auf dem Zielstand beide Anmelde-/Abmeldewege und der geprüfte schreibende Host-Ablauf. Das Authentifizierungsbackend der neuen Sitzung und die IPAM-Zuordnung wurden nicht zusätzlich unabhängig ausgelesen. Weitere Rollen-/API-Fälle und Scanner-Speicherung sind noch nicht nachgewiesen.

## 44. Aktuellen Quellstand und weitere Worktrees verglichen

Die vier Worktrees und ihre tatsächlichen Arbeitsdateien mit den Django-Release-Notes abgeglichen. Im Neustart waren Python 3.13, die festen Paketstände und die Initialmigration bereits vorhanden. Die Analyse priorisierte die Admin-Benutzeranlage und die Mailumstellung. Der ältere Test-Worktree enthielt für beide Punkte bereits passende Vorlagen. Details stehen im [Analysebericht](../DJANGO_AKTUALITAETSANALYSE_2026-11-16.md).

## 45. Benutzeranlage im Django-Admin korrigiert

Am 25. November 2026 `MyUserCreationForm` in [user/forms.py](project/application/user/forms.py) von `AdminUserCreationForm` ableiten lassen. Das Formular stellt damit das vom Django-Admin erwartete Feld `usable_password` bereit. In [user/admin.py](project/application/user/admin.py) über `add_fieldsets` die E-Mail zusätzlich auf der Anlageseite eingebunden.

Ergebnis: Der ursprüngliche `FieldError` war isoliert unter Django 5.2.16 reproduzierbar. Nach der Änderung lieferte die Anlageseite im Django-Testclient HTTP 200. Zwei Testbenutzer ließen sich in einer temporären SQLite-Datenbank mit und ohne lokales Passwort speichern. Beim ersten Benutzer wurden außerdem E-Mail und Passwort geprüft. Die Benutzeranlage unter Django 6.1.3 wurde zusätzlich im Browser bestätigt (Schritt 48).

## 46. Mailkonfiguration auf MAILERS umgestellt

Am 25. November 2026 in [settings.py](project/application/application/settings.py) `MAILERS["default"]` für beide Versandwege eingerichtet. `SMTP_DUMMY=True` wählt die Konsole. Andernfalls verwendet Django die bisherigen SMTP-Umgebungsvariablen, einen numerischen Port und STARTTLS. `DEFAULT_FROM_EMAIL` bleibt für den SMTP-Zweig erhalten. `mail.E001` wird nur bei gleichzeitig aktivem `DEV_MODE` und Konsolenversand unterdrückt.

Ergebnis: Beide Konfigurationszweige und die Begrenzung der Check-Ausnahme mit Testwerten geprüft. Die direkte Backend-Prüfung unter Django 5.2.16 bestätigte Konsolenausgabe und HTML-Anhang sowie STARTTLS und Anmeldung mit simuliertem SMTP-Transport.

## 47. Berichtsmail unter Django 6.1.3 auf der Konsole geprüft

Am 25. November 2026 das Dev-Web-Image neu gebaut und die Berichtsfunktion in einem einmaligen Container mit `DEV_MODE=True` und `SMTP_DUMMY=True` aufgerufen. Der Aufruf lässt sich aus `project` mit einer Beispieladresse wiederholen:

```bash
docker compose -p django-neustart -f docker-compose.dev.yml run --rm --build --no-deps \
  -e DEV_MODE=True -e SMTP_DUMMY=True --entrypoint python dev-web \
  manage.py shell -c 'from main.views import __send_report_email; __send_report_email("<p>Testbericht</p>", "Mailer-Test", "Testnachricht", ["test@example.invalid"])'
```

Ergebnis laut übermittelter Ausgabe: Build erfolgreich. Django gab `Mailer-Test` mit Nachrichtentext und HTML-Anhang `report.html` als MIME-Nachricht im Terminal aus. Der Konsolenversand ist damit belegt. Für den separaten Zustelltest fehlt in `.dev.env` noch `SMTP_URL`.

## 48. Admin-Benutzeranlage und Deployment-Check unter Django 6.1.3 bestätigt

Am 25. November 2026 bestätigte der Nutzer, dass sich im Browser unter `/admin/user/myuser/add/` nach dem Fix ein Benutzer anlegen ließ. Vor dem Fix hatte die Anlageseite einen Fehler gemeldet.

Den Dev-Webcontainer aus `project` neu gebaut und den Deployment-Check nach der Mailumstellung wiederholt:

```bash
docker compose -p django-neustart -f docker-compose.dev.yml up -d --build dev-web
docker compose -p django-neustart -f docker-compose.dev.yml exec dev-web python -m django --version
docker compose -p django-neustart -f docker-compose.dev.yml exec dev-web \
  python -Wa manage.py check --deploy --database=default --database=vulnerability_mgmt
```

Ergebnis laut übermittelter Ausgabe: Web-Image gebaut, beide Datenbankcontainer gesund, Webcontainer gestartet und Django `6.1.3` bestätigt. Der Check meldete die fünf bekannten Entwicklungswarnungen `security.W004`, `W008`, `W012`, `W016` und `W018` sowie `1 silenced` für die konfigurierte Ausnahme `mail.E001`. `mail.W001` und die frühere Warnung zu `EMAIL_BACKEND` erschienen nicht.

## 49. Versionswechsel auf Django 6.1.3 in Git gesichert

Auf `upgrade/django-neustart` die beiden Paketdateien gezielt mit `git add` vorgemerkt und mit `git diff --cached` geprüft. Commit `2e338df` (`chore: upgrade Django to 6.1.3`) enthält ausschließlich den Wechsel von 6.0.10 auf 6.1.3 in `requirements.txt` und `constraints.txt`.

## 50. Admin-Fix in Git gesichert

`user/forms.py` und `user/admin.py` gezielt vorgemerkt und den Diff vor dem Commit geprüft. Commit `062991f` (`fix: repair user creation in Django admin`) enthält den Wechsel auf `AdminUserCreationForm` und `add_fieldsets` für die Anlageseite. Der Browsertest ist in Schritt 48 dokumentiert.

## 51. Mailumstellung in Git gesichert

`application/settings.py` gezielt vorgemerkt und den Diff vor dem Commit geprüft. Commit `9166bf0` (`refactor: migrate Django email settings to MAILERS`) enthält die Umstellung für Konsole und SMTP sowie die Ausnahme für `mail.E001` im Entwicklungsmodus. Die Prüfungen sind in den Schritten 46–48 dokumentiert.

## 52. Regressionstest für Berichtsmail mit HTML-Anhang ausgeführt

Am 25. November 2026 [test_report_mail.py](project/application/main/tests/test_views/test_report_mail.py) ergänzt. Der Test ruft die Berichtsfunktion auf, prüft Betreff und Empfänger in Djangos Mail-Speicher und kontrolliert Dateiname, Typ und Inhalt des HTML-Anhangs.

```bash
docker compose -p django-neustart -f docker-compose.dev.yml run \
  --rm --build --no-deps --entrypoint python \
  -e DEV_MODE=True -e SMTP_DUMMY=True -e USE_LDAP=False \
  -e IPAM_TYPE=DUMMY -e FIREWALL_TYPE=DUMMY -e SCANNER_DUMMY=True \
  dev-web manage.py test main.tests.test_views.test_report_mail --verbosity 2
```

Ergebnis laut übermittelter Ausgabe: Dev-Image gebaut, beide Datenbank-Aliase übersprungen, Systemcheck ohne Befund. `Ran 1 test in 0.005s`, `OK`. Die Nachricht blieb im Speicher.

## 53. Regressionstests für die Benutzeranlage im Admin ausgeführt

Am 25. November 2026 den bisherigen Platzhalter `user/tests.py` durch das Testpaket `user/tests/` ersetzt. [test_admin.py](project/application/user/tests/test_admin.py) prüft die Anlageseite, das Speichern von E-Mail und lokalem Passwort sowie die Anlage ohne nutzbares lokales Passwort.

Den Docker-Testbefehl aus Schritt 52 mit dem Testpfad `user.tests.test_admin` ausgeführt.

Ergebnis laut übermittelter Ausgabe: Dev-Image gebaut, Testdatenbank `test_default` angelegt und nach dem Lauf entfernt. Der Alias `vulnerability_mgmt` wurde übersprungen. Systemcheck ohne Befund, `Ran 2 tests in 1.212s`, `OK`.
