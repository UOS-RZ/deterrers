# Zwischenstand: Django-Upgrade

Stand: 15. November 2026

**Aktuell läuft die Testanwendung mit Django 5.2.18 und Python 3.13.18. Das Upgrade auf Django 6.1.3 wurde noch nicht durchgeführt.**

## Bisher erledigt

- Eigenen Worktree und Branch sowie separate Docker-Bezeichnungen, Port und lokale Daten-/Logverzeichnisse eingerichtet.
- Django-Release-Notes gegen den Projektcode geprüft; Befunde dokumentiert und unabhängig gegengeprüft.
- Beide Dockerfiles auf Python 3.13 umgestellt; Web- und Job-Image erfolgreich gebaut. Paketabhängigkeiten und grundlegende Imports geprüft.
- Die 47 identischen Paketversionen beider Images erfasst, über `constraints.txt` festgelegt und nach erneutem Build bestätigt.
- Fehlende Initialmigration für die drei Schwachstellenmodelle erstellt. Migrationen auf beide Testdatenbanken angewendet; Tabellenverteilung geprüft: elf Tabellen in `default`, vier in `vulnerability_mgmt`.
- Log-Schreibrechte hergestellt, Django-Systemchecks für beide Datenbanken ohne Befund abgeschlossen und 178 statische Dateien bereitgestellt.
- Webanwendung gestartet; Anmeldeseite liefert HTTP 200 und wird im Browser dargestellt. Beide PostgreSQL-Container melden `healthy`. Fünf zur Entwicklungskonfiguration passende Deployment-Warnungen dokumentiert.
- Lokale Admin- und LDAP-Anmeldung einschließlich verwendeter Backends bestätigt. Benutzerliste, Sitzungserhalt, Abmeldung, Weiterleitung geschützter Seiten zur Anmeldung und erneute Anmeldung geprüft.

## Noch offen

Der Versionswechsel, weitere fachliche Funktions- und Integrationstests sowie die Ausführung der Hintergrundjobs sind noch nicht erfolgt. Die vorhandenen Testdateien enthalten noch keine automatisierten Testfälle.

Ausgeführte Befehle und zugehörige Ergebnisse: [Arbeitsschritte](DJANGO_UPGRADE_ARBEITSSCHRITTE.md).
