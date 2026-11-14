# Laufzeit, Abhängigkeiten und Datenbankstart

Stand der Untersuchung: 11. November 2026. Teilprüfung und unabhängige Gegenprüfung abgeschlossen; die Gegenprüfung und Präzisierung zu R-02 sind in `REVIEW.md` dokumentiert.

Untersuchter Stand: `/root/deterrers-django-neustart`, HEAD `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`. Keine Anwendung gestartet, keine Pakete installiert, keine echten Dienste angesprochen, keine `.env`-Inhalte gelesen.

## Bereits gelesene Projektdateien

- `project/application/Dockerfile` und `Dockerfile-supercronic`: jeweils Python `3.15-slim`.
- `project/application/requirements.txt`: Django 5.2.18; django-python3-ldap 0.16.1; diverse Django-nahe Pakete ohne feste Version.
- `project/docker-compose.dev.yml`, `project/docker-compose.prod.yml`: PostgreSQL 17.2; getrennte Datenbankdienste `default` und `postgres`.
- `project/application/application/settings.py`: zwei PostgreSQL-Aliase mit Router.
- `project/application/application/routers/db_router.py`: Zuordnung über App-Label.
- `project/application/entrypoint.sh`: Migrationen für beide Datenbanken, collectstatic und weitere Startbefehle; kein `set -e`.
- `project/application/vulnerability_mgmt/models.py`: drei persistente Modelle; auf dem gelesenen Stand noch keine eingecheckten Migrationen für diese App gefunden.

## Bewertungsmaßstab

`Bestätigt` bedeutet: Eine dokumentierte Anforderung oder Verhaltensänderung trifft auf eine nachgewiesene Projektstelle. Es bedeutet keinen ausgeführten Laufzeittest. `Offen` bedeutet: Die verwendete Paketversion oder deren Unterstützung ist mit dem Quellcode und den gelesenen Herstellerangaben nicht ausreichend belegt. Bestehende Einrichtungsprobleme werden ausdrücklich als solche bezeichnet.

## R-01 — Python-Version für Ausgangsstand und Zwischenschritt klären

**Bestätigte nicht unterstützte Kombination; vor einem belastbaren Vergleich zu klären.** Beide Dockerfiles beginnen in Zeile 3 mit `python:3.15-slim`, während [requirements.txt](/root/deterrers-django-neustart/project/application/requirements.txt:1) Django 5.2.18 festlegt. Django 5.2 und 6.0 unterstützen laut offizieller Tabelle Python bis 3.14; Python 3.15 ist bei Django 6.1 erst ab 6.1.3 aufgenommen.

Quelle: [Django/Python-Tabelle](https://docs.djangoproject.com/en/6.1/faq/install/#what-python-version-can-i-use-with-django).

**Folge:** Für den vorgesehenen Vergleich über 5.2 → 6.0 → 6.1 kann Python 3.15 nicht durchgehend als offiziell unterstützte Grundlage verwendet werden. Das beweist keinen konkreten Absturz. Eine gemeinsame unterstützte Python-Serie, beispielsweise 3.13 oder 3.14, ist für die Django-Schritte möglich; die übrigen Pakete müssen dazu separat passen. Web- und Job-Image gemeinsam berücksichtigen.

**Vorgeschlagene Prüfung:** Gewählte Versionen dokumentieren; später beide Images bauen, Versionsausgabe und `pip check` ausführen und denselben Satz fachlicher Prüfungen unter Ausgangs- und Zielversion durchführen. Keine Dockerfiles wurden dafür geändert.

## R-02 — `check` übergibt unter Django 6.1 standardmäßig alle Datenbank-Aliase

**Bestätigte relevante Verhaltensänderung.** [entrypoint.sh:3](/root/deterrers-django-neustart/project/application/entrypoint.sh:3) führt `python manage.py check --deploy` ohne Datenbankauswahl aus. Django 6.1 übergibt in diesem Fall alle konfigurierten Datenbanken an das Check-Framework. Auf diesem Projekt sind das `default` und `vulnerability_mgmt`.

Quelle: [Django 6.1: System checks](https://docs.djangoproject.com/en/6.1/releases/6.1/#system-checks); Bedienung der Auswahl: [check --database](https://docs.djangoproject.com/en/6.1/ref/django-admin/#cmdoption-check-database); präzisierender [Django-Quellcode der Check-Registry](https://raw.githubusercontent.com/django/django/stable/6.1.x/django/core/checks/registry.py).

**Präzisierung aus der unabhängigen Gegenprüfung:** Ohne ausdrücklich ausgewählte Aliase und ohne ausdrückliche Tag-Auswahl werden die mit dem Tag `database` registrierten Checks weiterhin herausgefiltert. Die verbleibenden Checks erhalten jedoch nun die Aliasliste und können sie verwenden. Die Änderung beweist deshalb weder eine Verbindung zu jeder Datenbank noch eine vollständige Prüfung der Schemas. Für ausdrücklich beabsichtigte Datenbankchecks `--database default --database vulnerability_mgmt` angeben.

Die Dev-Web-Konfiguration wartet auf beide PostgreSQL-Healthchecks ([Compose:21](/root/deterrers-django-neustart/project/docker-compose.dev.yml:21)); das ersetzt keine Prüfung der Anwendungszugänge und Schemas. Das neue Verhalten kann gewollt sein; keine pauschale Einschränkung auf eine Datenbank empfohlen.

**Vorgeschlagene Prüfung:** Standard- und Deployment-Checks sowie ausdrücklich ausgewählte Datenbankchecks in der isolierten Umgebung ausführen; gezielt festhalten, welche fehlende/fehlerhafte Verbindung welchen Fehler erzeugt. Startablauf und Check-Fehlerbehandlung zusammen prüfen.

## R-03 — PostgreSQL-Mindestversion erfüllt; tatsächlichen Treiber festhalten

**Keine notwendige PostgreSQL-Hauptversionserhöhung aus dem Django-6.1-Minimum erkennbar.** Beide Compose-Konfigurationen verwenden PostgreSQL 17.2; Django 6.1 verlangt mindestens PostgreSQL 15 und psycopg 3.1.12 (alternativ psycopg2 2.9.9).

Quelle: [Django 6.1 PostgreSQL notes](https://docs.djangoproject.com/en/6.1/ref/databases/#postgresql-notes).

Die Anforderung [requirements.txt:17](/root/deterrers-django-neustart/project/application/requirements.txt:17) lautet nur `psycopg[binary]`. Die später tatsächlich aufgelöste Version und die verfügbare Binärdatei für Python/Plattform sind daraus nicht ablesbar. Die Psycopg-Installationsdokumentation weist auf plattformabhängige Binärverfügbarkeit hin; ihre aktuell geöffnete Fassung ist als `3.3.9.dev1` bezeichnet und ersetzt deshalb keine Prüfung des gewählten stabilen Pakets. Quelle: [Psycopg Installation](https://www.psycopg.org/psycopg3/docs/basic/install.html#binary-installation).

**Vorgeschlagene Prüfung:** Stabile Treiberversion samt aufgelöstem Paketstand festhalten; Verbindung, Migrationen und Lesen/Schreiben für beide Aliase prüfen. PostgreSQL-Patchpflege ist davon eine eigene Betriebsaufgabe; hier wurde keine Prüfung von PostgreSQL-Sicherheitsmeldungen durchgeführt.

## D-01 — Abhängigkeitsstand ist noch nicht reproduzierbar festgelegt

**Bestätigter Planungsbefund, kein bewiesener Paketdefekt.** Die Anforderungen für DRF, Bootstrap, Wartungsmodus, Gunicorn, psycopg und mehrere weitere Pakete sind ohne Version angegeben ([requirements.txt:5](/root/deterrers-django-neustart/project/application/requirements.txt:5)). Die Dockerfiles aktualisieren außerdem pip und installieren daraus bei jedem Build neu ([Dockerfile:23](/root/deterrers-django-neustart/project/application/Dockerfile:23), [Job-Dockerfile:33](/root/deterrers-django-neustart/project/application/Dockerfile-supercronic:33)). Im untersuchten Worktree wurde keine Lock-/Constraints-Datei gefunden.

Die Paketauflösung kann sich zwischen Builds verändern. Eine gefundene Störung wäre dann nicht automatisch ausschließlich durch Django verursacht. Vor Vergleichen den aufgelösten Stand erfassen und gewünschte Paketänderungen begründen. Keine pauschale Umstellung aller Pakete auf ihre neueste Version.

### Herstellerabgleich der Django-nahen Pakete

| Paket im Projekt | Gelesene Primärquelle | Bewertung und nötiger Nachweis |
| --- | --- | --- |
| `django-python3-ldap==0.16.1` | [Metadaten der festgelegten Version](https://pypi.org/project/django-python3-ldap/0.16.1/) | Die Quelle beschreibt LDAP und eigene Benutzermodelle, weist aber keine ausdrückliche Django-6.1-Unterstützung nach. Python-Klassifikatoren reichen dort bis 3.12. Das ist **kein Beweis der Inkompatibilität**; LDAP-Backend mit gewähltem Django/Python installieren und gültige/ungültige Anmeldung sowie Benutzerabgleich prüfen. |
| `djangorestframework` ohne Version | [Herstelleranforderungen](https://www.django-rest-framework.org/#requirements), [DRF 3.18.0](https://www.django-rest-framework.org/community/release-notes/#3180) | Aktuelle Herstellerdokumentation nennt Django 5.2, 6.0 und 6.1. Die 3.18.0-Release Notes führen Django-6.1-Unterstützung ausdrücklich auf. Eine geeignete konkrete Version festlegen; aktuelle Installation ist unbekannt. Authentifizierung, Serializer und API-Antworten prüfen. |
| `django-bootstrap5` ohne Version | [Hersteller-Metadaten](https://pypi.org/project/django-bootstrap5/) | Aktuelle Metadaten nennen Django 5.2/6.0/6.1 und verlangen eine unterstützte Python/Django-Kombination. Tatsächlich installierte Version unbekannt; Templates und Formulare damit rendern. |
| `django-maintenance-mode` ohne Version | [Hersteller-Metadaten](https://pypi.org/project/django-maintenance-mode/) | Zum Lesezeitpunkt Version 0.23.0; Klassifikatoren nennen Django bis 6.0 und Python bis 3.14. Ausdrückliche Bestätigung für Django 6.1/Python 3.15 **offen**, nicht als nachgewiesener Fehler werten. Middleware, 503-Seite und die projektspezifischen Ausnahmen prüfen. |
| `gunicorn` ohne Version | [Hersteller-Installation](https://gunicorn.org/install/) | Aktuelle Dokumentation setzt Python ab 3.12 voraus. Das ist mit gemeinsamen Django-Python-Serien vereinbar; tatsächliche Gunicorn-Version bleibt offen. Die Produktions-Compose nutzt Gunicorn, Dev-Compose `runserver`: Start und HTTP-Verhalten über beide Betriebswege bestätigen. |

Die eingebundenen Pakete `bluecat-libraries==26.1.0`, `python-gvm==27.10.1`, `ldap3==2.9.1` und weitere Nicht-Django-Pakete wurden hier inventarisiert, aber nicht vollständig auf jede Python-3.15-Änderung oder jede externe API-Version untersucht. Deren tatsächliche Import-/Integrationsprüfung bleibt offen; die feste Versionsnummer allein beweist keine Kompatibilität. Der Schwerpunkt dieses Teilberichts sind Django-Laufzeitvoraussetzungen und die Django-nahen Abhängigkeiten.

## B-01 — Bestehende Lücke bei der reproduzierbaren Datenbankeinrichtung

**Bestätigter Quellcodebefund, bereits im Ausgangsstand; tatsächliches Live-Schema unbekannt.** Die App [vulnerability_mgmt/models.py](/root/deterrers-django-neustart/project/application/vulnerability_mgmt/models.py:6) enthält `Vulnerability`, `ScanReport` und `HostSilencedVulnerabilities`. Die Dateiinventur findet nur `user/migrations/0001_initial.py`; keine Migrationen der Schwachstellen-App und keine `MIGRATION_MODULES`-Umleitung. Der Router ordnet deren Modelle dem Alias `vulnerability_mgmt` zu ([db_router.py:20](/root/deterrers-django-neustart/project/application/application/routers/db_router.py:20)).

Das Startscript führt `migrate` für beide Aliase aus, ohne neue Migrationen zu erzeugen und ohne `--run-syncdb` ([entrypoint.sh:8](/root/deterrers-django-neustart/project/application/entrypoint.sh:8)). Django beschreibt `--run-syncdb` als Möglichkeit, Tabellen von Apps ohne Migrationen anzulegen; die bloße Ausführung des aktuellen Starts belegt deshalb die Anlage dieser Tabellen nicht. Quelle: [migrate --run-syncdb](https://docs.djangoproject.com/en/6.1/ref/django-admin/#cmdoption-migrate-run-syncdb).

**Vorgeschlagene Klärung:** Vor Versionswechsel den vorgesehenen Schemaaufbau festlegen, vorhandenes Schema und Migrationsgeschichte prüfen und den Aufbau einer leeren Testdatenbank reproduzieren. Historische Datenbanken nicht durch pauschales Löschen oder ungeprüftes `--fake` anpassen. Beide Aliase separat prüfen. Ob eine bisherige Installation Tabellen anderweitig angelegt hat, wurde nicht untersucht.

## B-02 — Startfehler werden nicht zuverlässig zum Containerfehler

**Bestehendes Verhalten, durch R-02 beim Upgrade besonders zu beachten.** Im Bash-Startscript fehlen `set -e` bzw. explizite Abbruchprüfungen für die aufeinanderfolgenden Check-, Migrations- und Static-Befehle. Danach kann `exec "$@"` weiterhin den Server starten. Zusätzlich unterdrückt `createsuperuser ... || true` jeden Fehler dieses Befehls, nicht nur einen bereits vorhandenen Benutzer ([entrypoint.sh:3](/root/deterrers-django-neustart/project/application/entrypoint.sh:3)).

**Vorgeschlagene Prüfung:** Einzelne Exitcodes und Datenbankzustände prüfen; einen vorgesehenen Startfehler kontrolliert nachstellen und erwarteten Abbruch festlegen. Ein laufender Servercontainer oder eine erfolgreiche Startseite ist allein kein Nachweis aller erfolgreichen Startbefehle. Keine neue Django-API-Anforderung, aber wichtig für belastbare Upgrade-Ergebnisse.

## B-03 — Quellcode wird ins Image kopiert; Dev-Mount liegt an anderer Stelle

**Bestehende Voraussetzung für richtige Tests.** Das Web-Image arbeitet in `/home/app/microservice` und kopiert den Code dorthin ([Dockerfile:16](/root/deterrers-django-neustart/project/application/Dockerfile:16), [Dockerfile:30](/root/deterrers-django-neustart/project/application/Dockerfile:30)). Der Dev-Mount zeigt stattdessen nach `/microservice` ([Compose:14](/root/deterrers-django-neustart/project/docker-compose.dev.yml:14)). Daher neue/angepasste Tests und Codeänderungen durch Neubauen und Erstellen des Webcontainers tatsächlich in den ausgeführten Stand bringen oder die Entwicklungsanbindung bewusst korrigieren. Ein bloßer Containerneustart übernimmt geänderten Quellcode an dieser Stelle nicht.

## Priorität für die Weiterarbeit

1. R-01: unterstützte gemeinsame Python-Grundlage für Ausgangsstand und Zwischenschritt wählen.
2. D-01: konkrete Abhängigkeitsstände erfassen/festlegen; offene Herstellerunterstützung praktisch prüfen.
3. B-01/B-02: Datenbankaufbau und verlässliche Startprüfung des Ausgangsstands sichern.
4. R-02: neuen Check-Datenbankzugriff in Start-/CI-Prüfung berücksichtigen.
5. R-03/B-03: beide PostgreSQL-Verbindungen und den tatsächlich ausgeführten Code-/Paketstand nachweisen.

## Abgeschlossen und offen

- [x] Offizielle Django-/Python-/PostgreSQL-/psycopg-Anforderungen mit Dateien abgeglichen.
- [x] Begrenzter Herstellerabgleich der aufgeführten Django-nahen Pakete durchgeführt.
- [x] Baseline-Probleme von neuen Upgrade-Anforderungen getrennt.
- [x] Befunde, Quellen und vorgeschlagene Prüfungen dokumentiert.
- [ ] Tatsächliche Paketauflösung, Image-Builds, Datenbankschemata und Integrationen praktisch prüfen — Folgearbeit, nicht Bestandteil dieses statischen Auftrags.
