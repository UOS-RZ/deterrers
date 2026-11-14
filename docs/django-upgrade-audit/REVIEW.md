# Unabhängige Gegenprüfung

Stand: 11. November 2026. Unabhängige inhaltliche Gegenprüfung abgeschlossen.

## Bisheriger Umfang

Die Teilberichte `RUNTIME_DEPENDENCIES.md`, `PYTHON.md`, `AUTH_MAIL_TEMPLATES.md`, `RELEASE_COVERAGE.md` und der Gesamtbericht `README.md` wurden gelesen und die wesentlichen Aussagen gegen Projektstellen sowie offizielle Detailquellen geprüft. Die Gegenprüfung verändert keine Anwendungsdateien und führt keine Anwendung, Tests oder externen Dienstoperationen aus.

## Bereits nachgeprüfte Aussagen

- Python 3.15 ist für den vorhandenen Django-5.2-Stand und den Django-6.0-Zwischenschritt keine offiziell unterstützte Kombination; der Bericht behauptet daraus zutreffend keinen bewiesenen Absturz.
- Der Datenbankrouter verteilt über das App-Label und leitet die Schwachstellenmodelle an `vulnerability_mgmt`. Das Startscript migriert beide Aliase; der Hinweis auf nicht belegte Schema-Reproduzierbarkeit ist angemessen. Die tatsächliche Live-Datenbank wurde nicht geprüft.
- Das Startscript kann nach einem fehlgeschlagenen Check-/Migrationsbefehl weiterlaufen. Die Einordnung als bestehende Voraussetzung und nicht neu verursachter Django-6-Fehler ist richtig.
- Der Download-Fehlerpfad liefert tatsächlich ein `Http404`-Ausnahmeobjekt zurück, obwohl der Generator `None` liefern kann. Die Einordnung als bestehender Baseline-Fehler ist begründet.
- Die Teilberichte unterscheiden fehlende Herstellerbestätigung von nachgewiesener Inkompatibilität. Diese Trennung muss in der Gesamtzusammenfassung erhalten bleiben.
- Die Mail-Umstellung ist als Deprecation eingeordnet. `mail.E001` ist ausdrücklich nur als Wechselwirkung bei einer `MAILERS`-Umstellung mit Entwicklungsbackend und `check --deploy` beschrieben; ein Fehler der derzeitigen alten Konfiguration wird nicht behauptet.
- Die elf eigenen Templates, die bestehenden CSRF-/Logout-Muster und die unveränderten öffentlichen Mailaufrufe stimmen mit den beschriebenen Nichttreffern überein. Das geerbte und fremde Verhalten bleibt zu Recht Gegenstand späterer Prüfungen.
- Alle lokalen Quellenverweise der vier geprüften Berichte zeigen auf vorhandene Dateien und gültige Zeilennummern.

## Präzisierung zu R-02

Die 6.1-Release-Notes sagen zutreffend, dass bei fehlender Datenbankauswahl alle Aliase bereitgestellt werden. Der [offizielle Registry-Code](https://raw.githubusercontent.com/django/django/stable/6.1.x/django/core/checks/registry.py) unterscheidet jedoch zwei Schritte: Ohne ausdrücklich ausgewählte Aliase und ohne Tags werden `database`-markierte Checks weiterhin herausgefiltert; danach erhalten die verbleibenden Checks alle Aliase, falls `databases=None` ist.

Die Bereitstellung aller Aliase bedeutet somit weder einen vollständigen Durchlauf sämtlicher Datenbankchecks noch einen garantierten Zugriff auf jede Verbindung. Für beabsichtigte Datenbankchecks beide Aliase ausdrücklich über `--database` auswählen. Diese Präzisierung wurde an die Hauptinstanz und den Autor des Laufzeitberichts zurückgemeldet und anschließend im Laufzeitbericht sowie der Gesamtübersicht berücksichtigt. Quellen: [check --database](https://docs.djangoproject.com/en/6.1/ref/django-admin/#cmdoption-check-database), [Registry-Implementierung](https://raw.githubusercontent.com/django/django/stable/6.1.x/django/core/checks/registry.py).

## Abschluss der Gegenprüfung

- [x] Gesamtbericht `README.md` prüfen.
- [x] Thematische Release-Abdeckung prüfen.
- [x] Endgültigen Auth-/Mail-/Template-Bericht prüfen.
- [x] Relevante Django-6.1-Check-/Mailer-Hinweise direkt mit den Detailquellen abgleichen.
- [x] Wesentliche Korrekturen oder verbleibende Unsicherheiten abschließend festhalten.

Nach der R-02-Präzisierung wurden keine weiteren wesentlichen sachlichen Korrekturen an den geprüften Befunden festgestellt. Die Gesamtübersicht hält die begrenzte Aussagekraft negativer Suchbefunde, die fehlenden Paket-/Laufzeitnachweise und die Trennung bereits bestehender Probleme von neuen Upgrade-Anforderungen ein. Die priorisierte Weiterarbeit stimmt mit den belegten Befunden überein.

Die Gegenprüfung ist eine zusätzliche Quellcode-/Dokumentationsprüfung und keine Betriebsfreigabe. Der tatsächliche Paketstand, Datenbankzustand und die vorgeschlagenen Funktions-/Integrationstests bleiben wie in den Berichten dokumentiert offen. Die abschließende Dateihash-/Dokumentprüfung ist separat in `VALIDATION.md` festgehalten.
