# Zwischenstand: Django-Upgrade

Stand: 16. November 2026

**Die Webanwendung läuft mit Django 6.0.10. Paket-/Systemchecks, HTTP-Zugriffe, reguläre und lokale Admin-Anmeldung, beide Abmeldungen sowie das Entfernen einer Host-Admin-Zuordnung sind erfolgreich geprüft. Für beide Testdatenbanken stehen keine Migrationen aus. Ziel ist Django 6.1.3.**

## Bisher erledigt

- Eigenen Worktree und Branch sowie separate Docker-Bezeichnungen, Port und lokale Daten-/Logverzeichnisse eingerichtet.
- Django-Release-Notes gegen den Projektcode geprüft; Befunde dokumentiert und unabhängig gegengeprüft.
- Beide Dockerfiles auf Python 3.13 umgestellt; Web- und Job-Image erfolgreich gebaut. Paketabhängigkeiten und grundlegende Imports geprüft.
- Die 47 identischen Paketversionen beider Images erfasst, über `constraints.txt` festgelegt und nach erneutem Build bestätigt.
- Fehlende Initialmigration für die drei Schwachstellenmodelle erstellt. Migrationen auf beide Testdatenbanken angewendet; Tabellenverteilung geprüft: elf Tabellen in `default`, vier in `vulnerability_mgmt`.
- Log-Schreibrechte hergestellt, Django-Systemchecks für beide Datenbanken ohne Befund abgeschlossen und 178 statische Dateien bereitgestellt.
- Webanwendung unter Django 5.2.18 gestartet; Anmeldeseite liefert HTTP 200 und wird im Browser dargestellt. Beide PostgreSQL-Container melden `healthy`. Fünf zur Entwicklungskonfiguration passende Deployment-Warnungen dokumentiert.
- Unter Django 5.2.18 lokale Admin- und LDAP-Anmeldung einschließlich verwendeter Backends bestätigt. Benutzerliste, Sitzungserhalt, Abmeldung, Weiterleitung geschützter Seiten zur Anmeldung und erneute Anmeldung geprüft.
- Bisherige Vorbereitungen einschließlich Constraints, neuer Migration und Dokumentation in lokalem Git-Commit `4363819` gesichert (14 Dateien). Lokale Zugangsdaten und PostgreSQL-Datenverzeichnisse sind nicht enthalten.
- Bisherige Web- und Job-Images mit zusätzlichen Tags bewahrt. Beide Testdatenbanken und die lokale Konfiguration außerhalb des Repositories gesichert; Inhaltsverzeichnisse beider Datenbankarchive erfolgreich gelesen.
- Django in `requirements.txt` und `constraints.txt` von 5.2.18 auf 6.0.10 angehoben. Beide Images erfolgreich neu gebaut; jeweils Python 3.13.18, Django 6.0.10 und `No broken requirements found.` bestätigt. Die drei bekannten Dockerfile-Hinweise bestehen weiter.
- Unter Django 6.0.10 Systemchecks für beide Datenbanken ohne Befund abgeschlossen; keine Python-Warnungen ausgegeben. Keine Modelländerungen erkannt und für beide Datenbanken keine ausstehenden Migrationen festgestellt.
- Webcontainer mit dem neuen Image erstellt und gestartet. Unter Django 6.0.10 Login und Stylesheet mit HTTP 200, geschützte Hostliste ohne Anmeldung mit Weiterleitung (302) und API ohne Token mit verweigertem Zugriff (401) bestätigt. Statische Dateien aktualisiert; die fünf bekannten Entwicklungswarnungen bestehen weiter.
- Browserzugriff durch Beenden und erneutes Einrichten der VS-Code-Portweiterleitung wiederhergestellt. Anmeldung mit dem regulären Konto `pmaskanakis` unter Django 6.0.10 erfolgreich.
- Unter Django 6.0.10 eine Admin-Zuordnung von einem Host entfernt, aus DETERRERS abgemeldet, im lokalen Django-Admin angemeldet und wieder abgemeldet. Nutzer bestätigt alle Abläufe; Admin-Abmeldung führt zurück zu `/login/`.

## Noch offen

Der Versionswechsel auf 6.1.3 sowie weitere API-/Berechtigungs-, Scanner- und Integrationsprüfungen stehen aus. Hintergrundjobs sind noch nicht gestartet; die vorhandenen Testdateien enthalten noch keine automatisierten Testfälle.

Ausgeführte Befehle und zugehörige Ergebnisse: [Arbeitsschritte](DJANGO_UPGRADE_ARBEITSSCHRITTE.md).
