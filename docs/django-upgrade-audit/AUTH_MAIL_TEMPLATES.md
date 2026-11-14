# Teilprüfung: Authentifizierung, Mail und Templates

Stand der Untersuchung: 11. November 2026. Inhaltliche Teilprüfung und unabhängige Gegenprüfung abgeschlossen; die Gegenprüfung ist in `REVIEW.md` dokumentiert.

Basis: Worktree `/root/deterrers-django-neustart`, Commit `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`, Django 5.2.18. Ziel: Django 6.1.3; zentral am 11. und 14. November bestätigt.

Umfang: eigenes Benutzermodell und Admin, LDAP-/Authentifizierungskonfiguration, E-Mail-Erstellung und Backend-Konfiguration, alle elf HTML-Templates, Formular-/CSRF-/URL-Verwendung. Keine Anwendung gestartet, keine Tests ausgeführt, keine `.env`-Werte gelesen oder verändert.

## Bearbeitungsstand

- [x] Benutzer-, Formular-, Admin- und Auth-Konfiguration gelesen.
- [x] Mailkonfiguration und Aufrufstelle ermittelt.
- [x] Alle HTML-Dateien inventarisiert.
- [x] Release Notes 6.0/6.1 und relevante Detaildokumentation abgeglichen.
- [x] Befunde und ausdrücklich nicht betroffene Änderungen dokumentiert.
- [x] Quellen und Zeilennummern geprüft.

## Ergebnis und Einordnung

In diesem Teilbereich wurde keine sicher nachgewiesene, sofort nötige Änderung an einem eigenen Aufruf einer entfernten Django-API gefunden. Bestätigt ist eine künftig erforderliche Mailkonfigurations-Umstellung. Weitere Punkte benötigen gezielte Laufzeitprüfungen oder eine bewusste Entscheidung für eine optionale Neuerung. Diese Aussage ist auf die unten dokumentierten Quellen und den eigenen Code beschränkt; sie bestätigt keine vollständige Betriebsfähigkeit.

| ID | Einordnung | Ergebnis |
| --- | --- | --- |
| AMT-01 | Bestätigte Deprecation | Bisherige Mail-Einstellungen auf `MAILERS` umstellen; bisheriger Weg bleibt für Django 6.1 zunächst unterstützt. |
| AMT-02 | Bedingte Auswirkung einer Umstellung | Bei `MAILERS` mit Konsolen-Backend trifft die bestehende Startprüfung auf den neuen Deployment-Check. |
| AMT-03 | Laufzeitprüfung nötig | Eigene User-/Admin-Klassen erben geändertes Django-Verhalten; LDAP-Bibliothek und lokaler Ausweichweg müssen gezielt geprüft werden. |
| AMT-04 | Abhängigkeit noch nachzuweisen | Bootstrap-Tags sind im eigenen Code zentral, ihre tatsächlich installierte Paketversion steht noch nicht fest. |

## AMT-01: Bisherige Mailkonfiguration ist in 6.1 veraltet

**Beleg im Projekt:** [settings.py:144](/root/deterrers-django-neustart/project/application/application/settings.py:144) wählt `EMAIL_BACKEND` für Konsole oder SMTP und setzt im SMTP-Zweig `EMAIL_HOST`, `EMAIL_PORT`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` und `EMAIL_USE_TLS`. `MAILERS` ist nicht definiert.

**Dokumentation:** [Mailer-Umstellung](https://docs.djangoproject.com/en/6.1/topics/email/#migrating-email-to-mailers) und [Mail-Deprecations in 6.1](https://docs.djangoproject.com/en/6.1/releases/6.1/#email-1).

**Bewertung:** Bestätigte Deprecation, kein unmittelbarer 6.1-Blocker. Bestehende Einstellungen gelten übergangsweise weiter; die Detaildokumentation nennt Django 2028 für den Wegfall. Die allgemeine 6.1-Release-Note enthält an einer Stelle noch die frühere Bezeichnung 7.0; für die Frist ist die Detaildokumentation samt Versionsumstellung maßgeblich.

**Vorgeschlagene Anpassung:** Bei der 6.1-Etappe die beiden Backend-Zweige in `MAILERS` mit einer `default`-Konfiguration übertragen. Bestehende Umgebungsvariablen können weiterhin als Eingaben dienen. `DEFAULT_FROM_EMAIL` bleibt gesondert relevant; [views.py:174](/root/deterrers-django-neustart/project/application/main/views.py:174) verwendet es als Reply-To und der Aufruf lässt den Absender aus den Einstellungen ergänzen. Diese Übertragung nicht vorzeitig als alleinige Konfiguration für den noch unter 5.2 laufenden Vergleichsstand einsetzen.

**Prüfung:** Konsolen- und SMTP-Zweig separat prüfen. Betreff, Text, Empfänger, Absender/Reply-To und HTML-Anhang kontrollieren; SMTP-Anmeldung und Zustellung zusätzlich mit der vorgesehenen Testgegenstelle nachweisen. [views.py:187](/root/deterrers-django-neustart/project/application/main/views.py:187) fängt Versandfehler ab und protokolliert sie. Ein Test ohne explizite Ergebniskontrolle könnte daher einen Fehlschlag übersehen. Das ist bereits vorhandenes Verhalten.

## AMT-02: `MAILERS`-Umstellung mit der Startprüfung abstimmen

**Beleg im Projekt:** [entrypoint.sh:3](/root/deterrers-django-neustart/project/application/entrypoint.sh:3) ruft auch im Entwicklungscontainer `check --deploy` auf. Der Dummy-Mailzweig verwendet das Konsolen-Backend.

**Dokumentation:** [System-Check `mail.E001`](https://docs.djangoproject.com/en/6.1/ref/checks/#mail) beanstandet ein nur für Entwicklung bestimmtes Backend im `default`-Eintrag von `MAILERS`, wenn `--deploy` verwendet wird.

**Bewertung:** Konkrete Wechselwirkung für eine geplante Umstellung auf `MAILERS` mit Konsolen-Backend. Es wurde nicht ausgeführt oder nachgewiesen, dass die derzeitige alte `EMAIL_BACKEND`-Konfiguration diesen Check bereits auslöst.

**Vorgeschlagene Prüfung:** Nach der Konfigurationsumstellung gewöhnlichen Check und Deployment-Check getrennt für Entwicklungs- und Zielbetrieb ausführen. Deployment-Prüfung und Entwicklungsmodus sinnvoll zuordnen. Das Startscript besitzt außerdem kein durchgängiges Abbrechen bei Fehlern; diese bestehende Startlogik wird im Laufzeitteil behandelt.

## AMT-03: Geerbte Authentifizierung und LDAP brauchen eigene Nachweise

**Belege im Projekt:** [MyUser](/root/deterrers-django-neustart/project/application/user/models.py:41) erbt von `AbstractUser`, [MyUserAdmin](/root/deterrers-django-neustart/project/application/user/admin.py:8) von `UserAdmin`. Eigene Formulare setzen im Wesentlichen das Modell und die Felder. [settings.py:247](/root/deterrers-django-neustart/project/application/application/settings.py:247) richtet bei LDAP zugleich den lokalen `ModelBackend` ein. Feldzuordnung und TLS liegen in demselben Settings-Zweig.

**Dokumentation und Einordnung:** Die Standard-Passwortberechnung und geerbte Admin-Darstellung ändern sich zwischen den Versionen. Daraus folgt keine notwendige eigene API-Reparatur. Die [Auth-Dokumentation](https://docs.djangoproject.com/en/6.1/topics/auth/default/) und [Admin-Dokumentation](https://docs.djangoproject.com/en/6.1/ref/contrib/admin/) beschreiben die weiterhin verwendeten Grundmechanismen. Die Kompatibilität der zusätzlichen LDAP-Bibliothek ist getrennt zu bewerten.

**Prüfung:** Lokale Anmeldung mit gültigem/falschem Kennwort, inaktiver Nutzer, Logout und anschließender verweigerter Zugriff; Admin-Benutzer anlegen/ändern und Rechte prüfen. LDAP-Anmeldung mit dafür geeignetem LDAP-Benutzer zusätzlich prüfen und Backend nachweisen. Ein erfolgreicher lokaler Login belegt bei der aktuellen Backend-Liste keinen LDAP-Erfolg. Laufzeit der Passwortprüfung unter der Zielkonfiguration beobachten.

**Hinweis zur Codezuordnung:** `MyUserManager` ist zwar in [user/models.py:6](/root/deterrers-django-neustart/project/application/user/models.py:6) definiert, aber dem Modell nicht als `objects` zugewiesen. Die Migration verwendet [Djangos UserManager](/root/deterrers-django-neustart/project/application/user/migrations/0001_initial.py:40). Die unbenutzte eigene Manager-Klasse ist deshalb kein Beleg für den tatsächlich verwendeten Anlegeweg und sollte nicht vorsorglich als Upgrade-Reparatur umgebaut werden.

## AMT-04: Template-Kompatibilität schließt Bootstrap ein

**Belege im Projekt:** Die Basis lädt [django_bootstrap5](/root/deterrers-django-neustart/project/application/main/templates/base_generic.html:2); zahlreiche Formulare verwenden `bootstrap_form`, `bootstrap_field`, `bootstrap_button` und `bootstrap_messages`. [requirements.txt](/root/deterrers-django-neustart/project/application/requirements.txt:9) schreibt für dieses Paket keine Version vor.

**Bewertung:** Im eigenen Template-Code keine belegte entfernte Django-Syntax. Die dahinter laufenden Bibliotheks-Tags sind damit noch nicht auf Kompatibilität geprüft. Version und Unterstützung gehören in die Abhängigkeitsprüfung.

**Prüfung:** Gewählte Paketversion festhalten und alle Formular-/Fehlerdarstellungen mit dieser Version rendern. Besonders Login, Abteilungswahl, Hostanlage und Regelanlage mit ungültigen Eingaben prüfen. Neue Framework-Neuerungen erfordern keine vorsorgliche Umstellung dieser Templates auf ein anderes Formularsystem.

## Ausdrücklich geprüfte, im eigenen Code nicht unmittelbar betroffene Änderungen

| Dokumentiertes Thema | Ergebnis im eigenen Code | Konsequenz |
| --- | --- | --- |
| 6.0: modernisierte interne E-Mail-Darstellung, entfernte interne Mailattribute | Keine eigenen Mail-Unterklassen, kein Zugriff auf `.message()`, `mixed_subtype`, `alternative_subtype`, `sanitize_address`, `BadHeaderError` oder konkrete MIME-Rückgabetypen. [Mailstelle](/root/deterrers-django-neustart/project/application/main/views.py:176) nutzt die öffentliche API. | Keine passende eigene Reparaturstelle gefunden; Ausgabe/Anhänge dennoch prüfen. |
| 6.0: optionale Mailargumente künftig benannt | `EmailMessage` erhält benannte Argumente; `attach` nutzt die dokumentierten drei Angaben, `send()` keine Zusatzargumente. | Vorhandene Aufrufstelle bereits passend. |
| 6.1: Mail-Verbindungsargumente und Bcc-Header | Keine explizite `connection`, kein `fail_silently`, kein `Bcc` im Header und keine Auswertung der nach `send()` gesetzten Connection. | Keine passende eigene Reparaturstelle gefunden. |
| 6.0/6.1: Admin-Hooks/-Templates ändern sich | Keine eigenen Admin-Templates, kein `wide`-/`object-tools`-/Breadcrumb-Override, keine eigene Implementierung von `lookup_allowed`, `InclusionAdminNode` oder internem ChangeList-Hook. Admin-Liste enthält nur `email` und `username`. | Keine direkte Anpassungsstelle an diesen Hooks; geerbte Seiten prüfen. |
| 6.1: `RemoteUserMiddleware` unter ASGI | Middleware nicht konfiguriert; LDAP verwendet ein Authentifizierungsbackend. | Diese Änderung ist keine LDAP-Reparaturanweisung für das Projekt. |
| 6.1: zusätzliche Request-Parameter an RedirectURLMixin-Hooks | Eigene Logout-Klasse überschreibt nur [get_default_redirect_url](/root/deterrers-django-neustart/project/application/user/views.py:11), nicht die betroffenen Hooks. | Kein eigener Signaturwechsel nötig. |
| 6.0: `querystring`-Verhalten | Tag nicht verwendet. Pagination baut `?page=...` in [Basis](/root/deterrers-django-neustart/project/application/main/templates/base_generic.html:93) und Hostliste direkt auf. | Keine notwendige Änderung; Verwendung des Tags wäre optional. |
| 6.0: `urlize`/`urlizetrunc`; 6.1: doppelte Punkte in Variablenpfaden | Nicht in den elf Templates gefunden. | Keine eigene Fundstelle. |
| 6.0: entfernte Übergangs-Formrenderer; URLField-Schema | Kein eigener Renderer oder `forms.URLField`; Formulare verwenden IP-/Choice-/Char-Felder. | Keine passende eigene Reparaturstelle. |
| 6.1: neuer Standardtext leerer Modell-Auswahlfelder | Eigene Choices werden ausdrücklich aufgebaut. | Darstellung von geerbten Admin-Formularen kontrollieren; kein Nachweis fehlerhafter Fachwerte. |
| Neue Template-Partials/CSP/Assets | Keine Partials oder CSP-Middleware konfiguriert. Vorhandene Templates enthalten `onclick`-Attribute und Bibliotheksassets. | Optionaler Ausbau. Bei späterer CSP-Aktivierung müssen diese Stellen gesondert berücksichtigt werden. |

Quellen für diese Kurzzuordnungen: [6.0 Release Notes](https://docs.djangoproject.com/en/6.0/releases/6.0/), [6.1 Release Notes](https://docs.djangoproject.com/en/6.1/releases/6.1/), [Mail-API](https://docs.djangoproject.com/en/6.1/topics/email/), [Template-Referenz](https://docs.djangoproject.com/en/6.1/ref/templates/builtins/). Das sind negative Suchbefunde im eigenen Code, keine Aussage über jeden eingebundenen Bibliothekscode.

## Auth-/Template-relevante Patchhinweise

- [6.0.6](https://docs.djangoproject.com/en/6.0/releases/6.0.6/): SMTP-STARTTLS-Fehlerbehandlung korrigiert. Das Projekt setzt TLS, verwendet an der eigenen Sendestelle jedoch nicht `fail_silently=True`; die beschriebene Kombination ist dort nicht belegt. Fehlerfall mit der ausgewählten Zielversion prüfen.
- [6.1.1](https://docs.djangoproject.com/en/6.1/releases/6.1.1/): Behebt mehrere frühe Admin-/Template-Regressionen. Eigene Admin-Spalten sind einfache Felder, eigene Template-Lookups enthalten keine doppelten Punkte. Die ungepinnte Bootstrap-Bibliothek kann weitere interne Rendering-Wege nutzen; daher nicht bei ungepatchtem 6.1 stehen bleiben.
- [6.1.3](https://docs.djangoproject.com/en/6.1/releases/6.1.3/): Behebt unter anderem Hashanzeige für bestimmte User-Admin-Konstellationen. Hier ist `AUTH_USER_MODEL` ausdrücklich `user.MyUser`, registriert wird genau dieses Modell, und es erbt von einer abstrakten Django-Klasse. Die beschriebenen Bedingungen eines abweichenden Modells oder konkreter Mehrtabellen-Vererbung wurden im eigenen Modell nicht gefunden. Ziel-Patch trotzdem verwenden; Admin mit eingeschränktem Nutzer prüfen.

Weitere Patches und Sicherheitsänderungen werden im zentralen Release-Abgleich dokumentiert.

## Bereits vorhandene sinnvolle Muster

- Logout ist [POST mit CSRF-Token](/root/deterrers-django-neustart/project/application/main/templates/base_generic.html:64) und passt zum weiterhin dokumentierten [LogoutView](https://docs.djangoproject.com/en/6.1/topics/auth/default/#django.contrib.auth.views.LogoutView).
- Der aktive Login-Teil enthält [ein verborgenes next-Feld](/root/deterrers-django-neustart/project/application/templates/registration/login.html:39). Der zusätzliche auskommentierte ältere Formularblock ändert diesen Befund nicht.
- Schreibende Host-Formulare enthalten CSRF-Tokens. Diese Quellcodebeobachtung bestätigt noch nicht die tatsächliche Host-/Origin-/Cookie-Konfiguration; dafür einen Test mit aktivierten CSRF-Prüfungen vorsehen.

## Inventar und Methode

Gelesen: `user/models.py`, `forms.py`, `admin.py`, `views.py`, Benutzer-Migration, Projekt-URLs und Settings; Mail-Erstellung in `main/views.py`; Formular-Feldtypen in `main/forms.py`; alle elf HTML-Dateien. Zusätzlich Suchläufe über eigenes Python/HTML/CSS auf betroffene Methoden, Header, Settings und Template-Tags. Keine Dateien der bisherigen Upgrade-Versuche als Beleg übernommen.

Template-Inventar: `main/templates/about.html`, `api_schema.html`, `base_generic.html`, `hosts_list.html`, `hostadmin_init.html`, `host/detail.html`, `host/general.html`, `host/host_firewall_policies.html`, `host/update_host_form.html`, `templates/503.html`, `templates/registration/login.html`.

Nicht behauptet: erfolgreicher LDAP-/SMTP-Kontakt, installierte Paketversionen, funktionierendes Rendern oder vollständige Laufzeitabdeckung. Die vorgeschlagenen Anpassungen wurden noch nicht umgesetzt.
