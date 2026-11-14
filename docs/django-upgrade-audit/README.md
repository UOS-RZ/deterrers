# Django-Upgrade: Befunde aus Dokumentation und Quellcode

Untersuchung: 11. November 2026; Abschluss: 14. November 2026. Statische Untersuchung des neuen Worktrees von Django **5.2.18** bis **6.1.3**. Die [offizielle Downloadseite](https://www.djangoproject.com/download/) nennt 6.1.3 auch bei der erneuten Prüfung am 14. November als aktuelle stabile Version. Die 82 erfassten Projektdateien stimmen weiterhin mit dem untersuchten Stand überein.

## Ergebnis für die weitere Arbeit

Im untersuchten eigenen Code wurde **keine eindeutige Verwendung der geprüften entfernten Django-API-Formen** gefunden. Das erspart vorsorgliche Umbauten etwa der vorhandenen `save()`-Aufrufe, URL-Konverter und CSRF-Formulare. Es ist keine Bestätigung, dass die Anwendung bereits unter der Zielversion funktioniert.

Die wesentlichen Arbeitspunkte sind eine unterstützte Python-Grundlage für den Vergleich, bestimmte Paketversionen, die künftige Mailkonfiguration und eine nachvollziehbare Datenbank-/Startprüfung. Mehrere dabei aufgefallene Probleme bestehen schon im Ausgangsstand und werden ausdrücklich getrennt behandelt.

Der Anwendungscode, die Zugangsdaten und die bisherigen Worktrees wurden für diesen Auftrag nicht verändert. Es wurden keine Images gebaut, Migrationen angewendet oder Dienste angesprochen. Gesichert wurden ausschließlich Untersuchungsunterlagen.

## Wo die Ergebnisse stehen

| Datei | Zweck |
| --- | --- |
| [STATUS.md](STATUS.md) | Abgeschlossene Arbeitspakete und Anleitung zur Fortsetzung bei Unterbrechung |
| [RELEASE_COVERAGE.md](RELEASE_COVERAGE.md) | Alle gelesenen Release-/Patchhinweise und ihr Projektbezug |
| [PYTHON.md](PYTHON.md) | Python, Modelle, Formulare, Views, API und URLs |
| [AUTH_MAIL_TEMPLATES.md](AUTH_MAIL_TEMPLATES.md) | Anmeldung, LDAP, Admin, Mail und alle HTML-Templates |
| [RUNTIME_DEPENDENCIES.md](RUNTIME_DEPENDENCIES.md) | Python-/Paketversionen, PostgreSQL, Migrationen und Startablauf |
| [REVIEW.md](REVIEW.md) | Unabhängige Gegenprüfung und erforderliche Präzisierungen |
| [INVENTORY.json](INVENTORY.json) | Ausgangs-Commit und Datei-Prüfsummen zur Zuordnung der untersuchten Quellen |
| [VALIDATION.md](VALIDATION.md) | Abschließende Dokument- und Quellenprüfung, keine Anwendungstests |

## Befunde mit Handlungsbedarf oder offenem Nachweis

Die IDs verweisen auf die ausführlichen Teilberichte. `Bestätigt` heißt, dass Dokumentation und vorhandene Projektstelle zusammenpassen. Ein als offen gekennzeichneter Nachweis ist kein Beleg für einen Defekt.

| Priorität | ID | Befund | Was wir als Nächstes damit tun |
| --- | --- | --- | --- |
| Vor dem Vergleich | R-01 | Beide Dockerfiles verwenden Python 3.15. Für Django 5.2 und den vorgesehenen 6.0-Zwischenschritt ist diese Serie nicht offiziell unterstützt. | Gemeinsame unterstützte Python-Grundlage samt übrigen Paketen festlegen. Web- und Job-Image einbeziehen. |
| Vor dem Vergleich | D-01 / PY-04 / AMT-04 | Mehrere Django-nahe Pakete haben keine feste Version. Deshalb ist ihr tatsächlich aufgelöster Stand noch unbestimmt. | Vorhandenen Stand erfassen, passende Versionen auswählen und reproduzierbar festhalten. |
| Vor dem Vergleich | D-01 | Für die verwendete LDAP-Version und den betrachteten Wartungsmodus-Stand ist die ausdrückliche Herstellerbestätigung für die Zielkombination offen. | Installation/Import und die tatsächlich verwendeten Backend-/Middleware-Abläufe prüfen. Fehlende Klassifikatoren allein sind keine Inkompatibilität. |
| Geplante Anpassung | AMT-01 | Die bisherige `EMAIL_BACKEND`-/`EMAIL_*`-Konfiguration ist unter 6.1 veraltet, funktioniert aber übergangsweise weiter. | Bei der 6.1-Etappe eine nachvollziehbare `MAILERS`-Umstellung vorsehen. |
| Bedingter Prüfpunkt | AMT-02 | Bei einer `MAILERS`-Umstellung mit Konsolen-Backend trifft der stets ausgeführte Deployment-Check auf `mail.E001`. | Entwicklungs- und Deployment-Prüfung sinnvoll zuordnen; beide Mailzweige kontrollieren. |
| Verhaltensprüfung | R-02 | Django 6.1 reicht bei fehlender expliziter Auswahl alle Datenbank-Aliase an die verbleibenden Checks weiter. | Datenbankchecks ausdrücklich für beide Aliase ausführen. Das neue Defaultverhalten ist kein vollständiger DB-Nachweis. |
| Laufzeitnachweis | AMT-03 / PY-05 | LDAP, geerbte Authentifizierung, API-Berechtigungen und die Scanner-Hintergrundverarbeitung brauchen konkrete Ergebniskontrollen. | Erfolgs- und Fehlerfälle prüfen; Backend, gespeicherte Funde und fertigen Hoststatus nachweisen. |

Die offiziellen Python-Anforderungen stehen in der [Kompatibilitätstabelle](https://docs.djangoproject.com/en/6.1/faq/install/#what-python-version-can-i-use-with-django). Die detaillierten Quellen der übrigen Befunde stehen jeweils direkt im Teilbericht.

## Bereits bestehende Probleme im Ausgangsstand

Diese Punkte werden nicht als durch Django 6 verursachte Fehler bezeichnet:

- **B-01:** Für die drei Schwachstellenmodelle sind keine eigenen Migrationen eingecheckt. Der Aufbau einer leeren Datenbank ist deshalb noch zu klären; über eine bestehende Live-Datenbank wird keine Behauptung getroffen.
- **B-02:** Das Startscript kann nach einem fehlgeschlagenen Check oder Migrationsbefehl weiterlaufen. Ein gestarteter Container bestätigt den erfolgreichen Aufbau daher nicht.
- **B-03:** Der Dev-Bind-Mount zeigt an eine andere Stelle als das ausgeführte Codeverzeichnis. Nach Änderungen müssen Image und Container den neuen Code tatsächlich enthalten.
- **PY-B01:** Ein Download-Fehlerpfad gibt `Http404()` als Objekt zurück. Für diesen erreichbaren Fehlerfall ist ein korrekter HTTP-Fehlerablauf festzulegen und zu prüfen.
- **Testbestand:** In den vorhandenen Testdateien wurden keine ausgearbeiteten `test_`-Funktionen/-Methoden gefunden. Das wurde durch Quellcode-/AST-Prüfung festgestellt, nicht durch einen Testlauf.

## Begründete Befunde ohne nötigen Umbau

- Die drei gefundenen `Model.save()`-Aufrufe verwenden keine entfernten positionalen Zusatzargumente.
- `BigAutoField` ist bereits ausdrücklich konfiguriert. Daraus entsteht keine Anweisung, alle Primärschlüssel zu ändern.
- Der eigene URL-Konverter `esc_ip` überschreibt keinen eingebauten Namen.
- Logout verwendet bereits POST mit CSRF-Token; das aktive Login-Formular enthält das `next`-Feld.
- Die eigene Mailstelle nutzt öffentliche APIs mit benannten Argumenten und keine betroffenen internen Mail-Unterklassen.
- PostgreSQL 17.2 erfüllt die Mindestversion des Django-Ziels. Die Treiberversion ist gesondert festzuhalten.
- Für die geprüften Spezial-ORM-/GIS-/Template-/Admin-Änderungen gibt es keine entsprechenden eigenen Treffer. Das gilt nicht automatisch für eingebundene Pakete.

Neue Tasks, Template-Partials, CSP, Fetch-Modi oder andere zusätzliche Möglichkeiten sind optionale spätere Entscheidungen. Ihre Einführung ist aus der bloßen Verfügbarkeit in Django 6 nicht erforderlich.

## Vorgeschlagene Reihenfolge nach dem Audit

1. **Befunde gemeinsam erklären:** R-01 und D-01 zuerst; für jede tatsächliche Änderung den Grund und den passenden Nachweis festhalten.
2. **Vergleichbaren Ausgangsstand herstellen:** Python/Pakete festlegen, Schemaaufbau und zuverlässige Startprüfung der bisherigen Django-Version klären.
3. **Gezielte Tests auf dem Ausgangsstand:** Passende bisherige Testarbeit einzeln übernehmen; Anmeldung, Rechte, API, Formularfehler sowie Scannerberichte mit und ohne konkrete Funde prüfen. Beide Datenbanken berücksichtigen.
4. **Django in geprüften Etappen aktualisieren:** Aktuelle Patchstände verwenden; für jede Etappe dieselben Erwartungen prüfen. Mailmodernisierung passend zur 6.1-Etappe behandeln.
5. **Benötigte echte Dienste und Betriebsweg bestätigen:** Nicht ausgeführte Integrationen bleiben offen. Scanner-Rückmeldeadresse, HTTPS, Jobs, tatsächlich benötigte Firewall-/Mail-Anbindungen und getrennte externe Testobjekte berücksichtigen.

## Prüfumfang und Grenzen

Die Untersuchung umfasst 63 eigene Python-Dateien, elf HTML-Templates, das eigene JavaScript sowie Build-/Start-/Compose-Konfiguration. Projektweite Suchläufe wurden um AST-Auswertung, Lesen der Fundstellen und Prüfung der jeweiligen Verwendung ergänzt. Beispiele für solche Unterscheidungen sind normale Python-Mengenoperationen statt gleichnamiger ORM-Methoden und ein zwar definierter, aber nicht zugewiesener eigener UserManager.

Gelesen wurden die Feature-Release-Notes 6.0/6.1, die danach relevanten 14 Patch-Seiten (5.2.19; 6.0.1 bis 6.0.10; 6.1.1 bis 6.1.3), die Deprecation-Timeline und gezielte Referenz-/Herstellerdokumentation. Diese Abgrenzung wird in der Coverage-Datei nachvollziehbar festgehalten.

Kein Bestandteil dieses Auftrags sind eine vollständige Prüfung fremden Bibliothekscodes, ein vollständiger Audit aller Nicht-Django-Abhängigkeiten, ein Live-Datenbankvergleich oder erfolgreiche Ende-zu-Ende-Tests. Deren offene Nachweise sind dokumentiert. Die bestehenden älteren Upgrade-Versuche wurden nicht als Beleg für diesen Quellcodeabgleich übernommen.
