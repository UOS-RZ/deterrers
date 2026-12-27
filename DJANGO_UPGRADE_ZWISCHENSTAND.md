# Zwischenstand: Django-Upgrade

Stand: 25. November 2026

**Django 6.1.3 läuft in der Testumgebung mit Python 3.13.18. Die Benutzeranlage im Admin ist korrigiert, die Mailkonfiguration auf `MAILERS` umgestellt und die Berichtsmail im Konsolentest bestätigt.**

## Bisher erledigt

- Eigenen Worktree und Branch sowie getrennte lokale Docker-/Datenverzeichnisse eingerichtet. VS-Code-Portweiterleitung erneuert; Browserzugriff funktioniert.
- Django-Release-Notes gegen den Projektcode abgeglichen und vier Worktrees verglichen. Befunde und vorhandene Testvorlagen dokumentiert.
- Beide Dockerfiles auf Python 3.13 umgestellt. Die 47 identischen Paketversionen des Ausgangsstands erfasst und über `constraints.txt` festgelegt.
- Fehlende Initialmigration für die drei Schwachstellenmodelle erstellt und auf beide Testdatenbanken angewendet. Tabellenverteilung geprüft: elf Tabellen in `default`, vier in `vulnerability_mgmt`.
- Rückkehrpunkte gesichert: Ausgangsstand in Commit `4363819`, geprüfter 6.0.10-Stand in Commit `825e890`; alte Images mit eigenen Tags bewahrt. Beide Testdatenbanken und lokale Konfiguration außerhalb von Git gesichert; Archivverzeichnisse lesbar.
- Django über 6.0.10 auf 6.1.3 aktualisiert und den Versionswechsel in `2e338df` gesichert. Beide Images erfolgreich gebaut und mit Python 3.13.18, Django 6.1.3 und `pip check` geprüft.
- Unter 6.1.3 Systemchecks ohne Befund abgeschlossen. Keine Modelländerungen und keine ausstehenden Migrationen in beiden Datenbanken.
- Webcontainer mit 6.1.3 gestartet; statische Dateien aktualisiert. Login und Stylesheet liefern HTTP 200; Hostliste ohne Anmeldung leitet zum Login (302), API ohne Token verweigert Zugriff (401).
- Reguläre und lokale Admin-Anmeldung sowie beide Abmeldewege unter 5.2.18, 6.0.10 und 6.1.3 geprüft. Unter 6.0.10 und 6.1.3 eine Admin-Zuordnung von einem Host erfolgreich entfernt.
- Admin-Benutzeranlage auf `AdminUserCreationForm` umgestellt und E-Mail zur Anlageseite hinzugefügt. Speichern mit und ohne lokales Passwort isoliert unter Django 5.2.16 geprüft. Benutzeranlage im Browser unter 6.1.3 bestätigt. Fix in `062991f` gesichert.
- `EMAIL_BACKEND` und die SMTP-Einstellungen durch `MAILERS["default"]` ersetzt und in `9166bf0` gesichert. Konsole und SMTP-Optionen lokal geprüft. Berichtsmail mit HTML-Anhang im frisch gebauten Django-6.1.3-Web-Image auf der Konsole bestätigt.
- Deployment-Check nach der Mailumstellung unter 6.1.3 für beide Datenbank-Aliase wiederholt. Fünf bekannte Entwicklungswarnungen, `mail.E001` wie konfiguriert unterdrückt, keine weiteren Mailwarnungen.
- Erster automatisierter Regressionstest unter 6.1.3 erfolgreich. Die Berichtsmail wurde mit erwartetem Betreff, Empfänger und HTML-Anhang im Speicher geprüft.
- Zwei automatisierte Admin-Tests unter 6.1.3 bestanden. Die Benutzeranlage speichert E-Mail und lokales Passwort korrekt und unterstützt die Anlage ohne lokales Passwort.

## Noch offen

- SMTP-Zustellung ins Postfach prüfen, sobald der SMTP-Server für die Testumgebung konfiguriert ist.
- Regressionstest für Datenbankrouting ergänzen. Weitere API-, Berechtigungs-, Scanner- und Integrationsprüfungen sowie Hintergrundjobs stehen aus.

Ausgeführte Befehle und Ergebnisse: [Arbeitsschritte](DJANGO_UPGRADE_ARBEITSSCHRITTE.md).
