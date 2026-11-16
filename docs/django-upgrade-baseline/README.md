# Aufbau des vergleichbaren Ausgangsstands

Stand: 15. November 2026. Folgearbeit zum [statischen Audit](../django-upgrade-audit/README.md).

## Bisherige Ergebnisse

- [x] Beide Dockerfiles von `python:3.15-slim` auf `python:3.13-slim` geändert; Dateiunterschiede geprüft.
- [x] Web-Image `deterrers-application:django-neustart` erfolgreich gebaut; Buildausgabe vom Nutzer übermittelt.
- [x] Python-Version im Web-Image laut übermittelter Prüfung: **3.13.18**.
- [x] Django-Version im Web-Image laut übermittelter Prüfung: **5.2.18**.
- [x] `python -m pip check` meldet laut übermittelter Prüfung: **No broken requirements found.**
- [x] Paketstand mit `pip freeze` exportiert; die vorhandene [requirements-web.freeze.txt](requirements-web.freeze.txt) wurde direkt eingelesen und mit der übermittelten Ausgabe abgeglichen.

Der erfolgreiche Build und die Versionsausgaben belegen noch keinen erfolgreichen Anwendungsstart oder Dienstkontakt. Die Prüfbefehle überspringen den normalen Entrypoint.

## Zugehöriger Build

Vom Nutzer übermittelte Buildkennung:

- Web-Image-ID: `sha256:04ec1f3e94acfefcfb85eda9916a77479a0c154c53ca4e9b9be2ea2abb1e1787`
- Aufgelöstes Basis-Image: `python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90`

Der Nutzer bestätigt am 15. November zusätzlich den erfolgreichen Build von `deterrers-supercronic:django-neustart`:

- Job-Image-ID: `sha256:cd23798ae8b095b3ef9fc52f9c1b4c6476c9b538dd0b6fd77c701276b26347ce`
- Dasselbe aufgelöste Python-Basis-Image wie beim Web-Build.
- Anschließend vom Nutzer bestätigte Prüfungen im Job-Image: Python **3.13.18**, Django **5.2.18**, `pip check`: **No broken requirements found.**
- Zwei Hinweise `LegacyKeyValueFormat` zu den bisherigen `ENV key value`-Zeilen und ein Hinweis `JSONArgsRecommended` zur Shell-Form von `CMD`. Der Build ist dennoch erfolgreich. Eine spätere Dockerfile-Bereinigung wird getrennt von der Python-/Django-Prüfung behandelt; keine solche Änderung wurde hier vorgenommen.

Der Tag kann durch einen späteren Build neu belegt werden. Die Kennungen beziehen sich auf den hier dokumentierten ersten Build.

### Erneuter Build mit aktivierten Constraints

Die vom Nutzer übermittelte Buildausgabe bestätigt für beide Images einen erfolgreichen neuen Installationsschritt `pip install -r requirements.txt -c constraints.txt`:

- Web-Image-ID: `sha256:6393bb8497dfee7f69ae4e27167940426327da0ed9fe787f83e26d358e3831db`
- Job-Image-ID: `sha256:1cbee2e49fb55131365c3d9e47528e7ed976f28c15a4cf46343133a1a502a55d`
- Python-Basis-Digest unverändert gegenüber den ersten Builds.
- Die drei bereits dokumentierten Dockerfile-Hinweise erscheinen weiterhin beim Job-Build.

Die Tags zeigten nach diesem Build auf die genannten Images. Die neuen Paketlisten wurden gespeichert und direkt mit den ursprünglichen Momentaufnahmen verglichen: für beide Images alle 47 Einträge unverändert.

### Neubau mit der Initialmigration

Die vom Nutzer übermittelte Buildausgabe bestätigt beide erfolgreichen Neubauten nach Erzeugung von `vulnerability_mgmt/migrations/0001_initial.py`:

- Web-Image-ID: `sha256:f25bf8c83b1a287c08d0db8549b33ce6e1c26bed899149cce9f4dec40be85139`
- Job-Image-ID: `sha256:8e285b3e510bc2539dd67a6d908d2c3ca1a4ee4afc40688075a4a9d883ca8fb2`
- Anwendungscode mit `COPY .` neu übernommen; Paketinstallationen aus dem Cache, Python-Basis-Digest unverändert.
- Die drei bekannten Dockerfile-Hinweise beim Job-Build bestehen weiter.

Die Tags zeigen jetzt auf diese Images. Zum Zeitpunkt dieses Neubaus war noch keine Migration angewendet; Anwendung und Hintergrundjobs weiterhin nicht gestartet.

## Konkret gewordene Paketstände

| Paket | Version im exportierten Web-Image |
| --- | --- |
| Django | 5.2.18 |
| Django REST Framework | 3.18.3 |
| django-bootstrap5 | 26.4 |
| django-maintenance-mode | 0.23.0 |
| django-python3-ldap | 0.16.1 |
| ldap3 | 2.9.1 |
| psycopg / psycopg-binary | 3.3.9 / 3.3.9 |
| BlueCat Libraries | 26.1.0 |
| python-gvm | 27.10.1 |
| Gunicorn | 27.0.1 |

Damit ist für diesen Build geklärt, welche zuvor ungepinnten Pakete installiert wurden. Der Export ist eine Momentaufnahme; die ursprünglichen Anforderungen wurden dadurch noch nicht auf diesen Stand festgelegt.

Der Job-Export liegt in [requirements-jobs.freeze.txt](requirements-jobs.freeze.txt). Beide Dateien wurden direkt eingelesen und sind bytegleich: 47 Einträge, gemeinsame SHA256-Prüfsumme `5c70ce98f2cdbf92ba6f2d62a777626a5abf0f2e07cbd9003ce017371772e74a`. Der Nutzer hat diese Vorgaben anschließend nach `project/application/constraints.txt` kopiert und beide Dockerfiles auf `COPY ./requirements.txt ./constraints.txt ./` sowie `pip install -r requirements.txt -c constraints.txt` angepasst. Dateigleichheit und Einbindung wurden direkt geprüft. Beide Neubauten mit aktivierten Constraints sind erfolgreich; die neuen Exporte `requirements-web.constrained.freeze.txt` und `requirements-jobs.constrained.freeze.txt` wurden direkt geprüft und stimmen jeweils mit ihrer ursprünglichen Momentaufnahme überein.

Herstellerabgleich am 15. November:

- Die [DRF-3.18-Release-Notes](https://www.django-rest-framework.org/community/release-notes/#3180) nennen die Unterstützung für Django 6.1. Die installierte Version gehört zu dieser Serie; eigene API-Tests bleiben erforderlich.
- Die [Metadaten von django-bootstrap5 26.4](https://pypi.org/project/django-bootstrap5/26.4/) nennen Django 5.2, 6.0 und 6.1 sowie Python 3.13. Das tatsächliche Rendering wird separat geprüft.
- Die [Metadaten von django-maintenance-mode 0.23.0](https://pypi.org/project/django-maintenance-mode/0.23.0/) nennen Django bis 6.0. Eine ausdrückliche Bestätigung für 6.1 bleibt offen; das ist kein Beleg für einen Defekt.
- Für LDAP bleiben die im Audit beschriebenen Backend-/Anmeldetests erforderlich. Die erfolgreiche Paketinstallation bestätigt diese Funktionen nicht.

## Nächste Prüfungen

- [x] Wichtige Bibliotheken und vom Projekt verwendete Client-Klassen im Web-Image importieren. Der Nutzer bestätigt am 15. November die Ausgabe `Grundlegende Imports erfolgreich.` für Django, DRF, Bootstrap, Wartungsmodus, LDAP-Bibliotheken, psycopg, BlueCat-Client sowie Gmp/SSHConnection. Dies ist keine Django-Initialisierung oder Dienstverbindungsprüfung.
- [x] Erfasste Paketversionen als Constraints-Datei festlegen und in beide Dockerfiles einbinden.
- [x] Beide Images mit aktivierten Constraints neu bauen; erfolgreiche Installationsschritte und neue Image-IDs anhand der übermittelten Ausgabe dokumentiert.
- [x] Den tatsächlichen Paketstand der neu gebauten Images gegen die ursprünglichen Momentaufnahmen prüfen; beide Vergleiche vom Nutzer bestätigt und die vier Exportdateien direkt abgeglichen.
- [x] Job-Image mit derselben Python-Grundlage bauen; erfolgreicher Build vom Nutzer bestätigt.
- [x] Python-/Django-Version und Paketabhängigkeiten im Job-Image prüfen; Ergebnisse vom Nutzer bestätigt.
- [x] Paketstand des Job-Images exportieren und mit dem Web-Image vergleichen; beide Dateien direkt geprüft, alle 47 Einträge identisch.
- [x] Beide PostgreSQL-Testcontainer gestartet; Nutzer bestätigt für `default` und `postgres` den Status `healthy`.
- [x] Log-Schreibrechte hergestellt: Containerbenutzer UID/GID 1000:1000 ermittelt; Nutzer bestätigt Besitzerwechsel von `project/dev-logs` auf 1000:1000 bei Modus 0755.
- [x] Lesende Django-Verbindungen und Migrationsstand beider Datenbanken mit `showmigrations` geprüft; Nutzer bestätigt erfolgreiche Ausgaben, alle bekannten Migrationen noch nicht angewendet. Eigene Migration für `vulnerability_mgmt` fehlt weiterhin.
- [x] Initialmigration für die drei Schwachstellenmodelle mit `makemigrations vulnerability_mgmt --dry-run --verbosity 3` vorgeschlagen und mit den vorhandenen Modellen abgeglichen; keine Änderung am Datenbankschema.
- [x] Geprüfte Initialmigration dauerhaft im Worktree erzeugt: `vulnerability_mgmt/migrations/0001_initial.py` und `__init__.py` vorhanden. Nutzer bestätigt die Erzeugung mit zusätzlichem App-Volume-Mount und `--user 0:0`; Datei direkt eingelesen und gegen die Modelle geprüft. Noch keine Migration angewendet.
- [x] Neue Migration durch erfolgreiche Neubauten in beide Images übernommen; Buildausgaben und neue Image-IDs dokumentiert.
- [x] Migrationspläne mit `migrate --plan --database=default` und `--database=vulnerability_mgmt` geprüft; beide Nutzer-Ausgaben enthalten die neue Initialmigration mit den drei erwarteten Modellen. Gleiche Migrationslisten sind mit dem vorhandenen Router erwartbar; noch keine Migration angewendet.
- [x] Migrationen mit `migrate --database=default --noinput` und `--database=vulnerability_mgmt --noinput` angewendet; beide Nutzer-Ausgaben melden für alle aufgeführten Migrationen `OK`. Dies umfasst auch vom Router übersprungene Tabellenoperationen.
- [x] Tatsächlich vorhandene Tabellen mit `connections[alias].introspection.table_names()` ausgelesen; Nutzer-Ausgabe bestätigt elf Tabellen in `default` und vier in `vulnerability_mgmt`. Letztere enthält ausschließlich `vulnerability_mgmt_hostsilencedvulnerabilities`, `vulnerability_mgmt_scanreport`, `vulnerability_mgmt_vulnerability` und `django_migrations`. Keine Schwachstellentabellen in `default`; Verteilung entspricht dem Router.
- [x] Django-Systemchecks mit `python -Wa manage.py check --database=default --database=vulnerability_mgmt` ausgeführt; Nutzer-Ausgabe: `System check identified no issues (0 silenced).` Keine Python-Warnungen ausgegeben. Dies umfasst die aktivierten Systemchecks, keine fachlichen Funktions- oder externen Integrationstests.
- [x] Statische Dateien mit `collectstatic --noinput` im vorgesehenen Volume bereitgestellt; Nutzer bestätigt `178 static files copied to '/home/app/microservice/static'.` Schreibzugriff erfolgreich, Auslieferung im Browser noch offen.
- [x] Lokales Administratorkonto mit `createsuperuser --database=default --noinput` angelegt; Nutzer bestätigt `Superuser created successfully.` Verwendet wurden die vorhandenen `DJANGO_SUPERUSER_*`-Werte aus `.dev.env`; keine Werte dokumentiert.
- [x] Webcontainer mit `up -d dev-web` gestartet; Nutzer-Ausgabe von `ps` zeigt beide Datenbanken `healthy`, Webcontainer `Up` und Port `127.0.0.1:8081->80/tcp`. Erster Logabruf unmittelbar danach ohne Startmeldungen; vollständiger Django-Start noch unbestätigt.
- [x] Django-Start und lokale HTTP-Erreichbarkeit bestätigt: Nutzer-Ausgabe meldet `HTTP-Status: 200`; Logs zeigen Django 5.2.18 und erfolgreichen `GET /login/`. Migrationen beider Datenbanken vollständig abgearbeitet, 178 statische Dateien unverändert. Erneute Kontoanlage meldet erwartbar einen vorhandenen Benutzernamen; Startskript setzt mit `|| true` fort.
- [x] Fünf Deployment-Warnungen aus dem Startskript erfasst: `security.W004`, `W008`, `W012`, `W016`, `W018` (HTTPS/HSTS, sichere Cookies, Debug). Entsprechen der aktuellen Entwicklungskonfiguration `DEV_MODE=True`, `DJANGO_DEBUG=True`; gewöhnliche Systemchecks weiterhin ohne Befund. Kein Nachweis einer geeigneten Produktionskonfiguration oder funktionierender externer Dienste.
- [x] Browserzugriff über VS Code Remote SSH mit Weiterleitung von VM-Port 8081 hergestellt; Nutzer bestätigt die sichtbare und gestaltete Anmeldeseite. Keine vollständige Einzelprüfung aller statischen Dateien.
- [x] Admin-Anmeldung und Aufruf von `Users` im Browser geprüft; Nutzer bestätigt genau ein sichtbares Konto (`deterrers-admin`). Sitzung bleibt beim Seitenwechsel erhalten.
- [x] Authentifizierungsbackend aus der gespeicherten, noch nicht abgelaufenen Admin-Sitzung gelesen; Nutzer bestätigt `django.contrib.auth.backends.ModelBackend`. Lokaler Anmeldeweg nachgewiesen; kein Nachweis für LDAP.
- [x] Erfolgreiche LDAP-Anmeldung für `pmaskanakis` anhand der gespeicherten, noch nicht abgelaufenen Sitzung nachgewiesen; Nutzer bestätigt `django_python3_ldap.auth.LDAPBackend`. Rollenberechtigungen und weitere LDAP-Testfälle sind damit nicht vollständig geprüft.
- [x] Admin-Abmeldung und Zugriffsschutz geprüft: Nutzer bestätigt nach `Log out` die Weiterleitung von `/admin/user/myuser/` zum Anmeldeformular sowie erfolgreiche erneute Anmeldung. Nachweis für diese Admin-Seite und den abgemeldeten Zustand; kein vollständiger Rollen-/Berechtigungstest.
- [x] Anwendungseigenes Loginformular mit `/login/?next=/hostadmin/about/` geprüft; Nutzer bestätigt erfolgreiche Anmeldung mit regulärem Konto und Anzeige `User: pmaskanakis` auf der About-Seite. LDAP-Backend anschließend aus der Sitzung bestätigt.
- [x] Eigene Abmeldeansicht über `Logout` geprüft; Nutzer bestätigt Weiterleitung zur Anmeldeseite mit `You are successfully logged out.`, erneute Anmeldepflicht beim direkten Aufruf von `/hostadmin/hosts/` und erfolgreiche erneute Anmeldung zur About-Seite.
- [ ] Hostliste mit angemeldetem LDAP-Konto und tatsächlicher BlueCat-Anbindung prüfen.
- [ ] Fachliche Abläufe und externe Anbindungen prüfen.

Die Assistenz dokumentiert die vom Nutzer ausgeführten Builds und Containerprüfungen. PostgreSQL-Container und Django-Entwicklungsserver laufen; Anmeldeseite lokal per HTTP erreichbar. Hintergrundjobs wurden noch nicht gestartet. Die abgeschlossene Quellcodeinventur im Audit bleibt historisch auf ihren dort angegebenen Stand bezogen; die beiden Python-Dockerfile-Änderungen sind bewusste nachfolgende Arbeit.
