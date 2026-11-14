# Bearbeitungsstand: Django-Dokumentation gegen DETERRERS

Untersuchung: 11. November 2026. Abschluss und erneute Dateiprüfung: 14. November 2026. Der statische Dokumentations-/Quellcodeabgleich ist abgeschlossen.

## Auftrag und Grenzen

Die offiziellen Django-Änderungen vom vorhandenen Django 5.2.18 bis zur aktuellen stabilen Zielversion mit dem Projekt abgleichen. Quellen, betroffene Stellen, sichere Befunde, offene Fragen und vorgeschlagene Prüfungen dokumentieren. Anwendungsdateien und Zugangsdaten bleiben während der Untersuchung unangetastet. Es werden keine Dienste gestartet oder angesprochen.

## Ausgangspunkt

- Worktree: `/root/deterrers-django-neustart`
- Branch: `upgrade/django-neustart`
- Untersuchte Quellcodebasis: `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`. Ein nachfolgender Dokumentations-Commit ändert diese Zuordnung nicht.
- Vorhandene lokale Änderungen: `project/.dev.env`, `project/docker-compose.dev.yml`; außerdem `DJANGO_UPGRADE_NOTIZEN.md` ungetrackt.
- Django laut requirements: 5.2.18.
- Python laut beiden Dockerfiles: 3.15.
- Zielversion am 11. November anhand der offiziellen Downloadseite geprüft und am 14. November erneut bestätigt: Django 6.1.3.

## Arbeitspakete

- [x] Offizielle Zielversion und relevante Release-/Patchhinweise erfassen: Feature-Releases 6.0/6.1, 5.2.19, 6.0.1–6.0.10 und 6.1.1–6.1.3.
- [x] Python-Code, ORM, Views, Formulare, API und URL-Verarbeitung abgleichen; `PYTHON.md` gespeichert.
- [x] Authentifizierung, Mail, Templates und zugehörige Einstellungen abgleichen; `AUTH_MAIL_TEMPLATES.md` gespeichert.
- [x] Laufzeit, Abhängigkeiten, Migrationen und Startskripte abgleichen; `RUNTIME_DEPENDENCIES.md` gespeichert.
- [x] Befunde unabhängig gegenprüfen und Unsicherheiten kennzeichnen; `REVIEW.md` gespeichert, R-02 präzisiert.
- [x] Gesamtbericht `README.md` und Übersicht `RELEASE_COVERAGE.md` erstellt.
- [x] Quellenverweise, Zeilennummern und unveränderten Anwendungscode überprüfen; 82 Datei-Prüfsummen, 63 Python-Dateien und lokale Verweise geprüft.

## Fortsetzung

Zuerst `README.md` lesen und R-01/D-01 gemeinsam mit dem Nutzer besprechen: unterstützte Python-Grundlage und konkrete Paketstände festlegen. Anschließend Ausgangsstand und Datenbankaufbau vorbereiten, passende vorhandene Tests übernehmen und erst danach das Upgrade umsetzen. Diese Folgearbeit wurde noch nicht ausgeführt. Den abgeschlossenen statischen Abgleich wiederverwenden; bei späteren Quellcodeänderungen die betroffenen Befunde gezielt neu bewerten.

## Ergebnisse

Alle Teilberichte, Gesamtübersicht, Release-Abdeckung, unabhängige Gegenprüfung und Abschlussprüfung liegen in diesem Ordner. Einstieg: `README.md`. Die Unterlagen werden als eigener lokaler Dokumentations-Commit gesichert. Praktische Paket-, Datenbank- und Integrationsnachweise sind weiterhin offen und im Gesamtbericht aufgeführt.
