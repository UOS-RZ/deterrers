# Geprüfte Veröffentlichungen und Projektbezug

Stand: 11. November 2026. Ziel laut [offizieller Downloadseite](https://www.djangoproject.com/download/): Django **6.1.3**. Ausgangspunkt: **5.2.18**, HEAD `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`.

## Umfang und Bedeutung

Die beiden Feature-Release-Notes, sämtliche unten aufgeführten Patch-Release-Notes und die relevante [Deprecation-Timeline](https://docs.djangoproject.com/en/6.1/internals/deprecation/) wurden gelesen. Einzelne neue Funktionen werden thematisch zusammengefasst, wenn derselbe begründete Nichtgebrauch gilt, etwa die gesamte GIS-Funktionsgruppe. Diese Übersicht ist keine Aufforderung, jede Neuerung einzubauen.

`Kein eigener Treffer` bezieht sich auf die inventarisierten eigenen Dateien. Das bestätigt weder den Code eingebundener Pakete noch den tatsächlichen Zustand einer Datenbank. `Prüfen` kennzeichnet eine relevante Verhaltensänderung oder eine verbleibende Laufzeitfrage. Die Erläuterungen und genauen Stellen stehen in den Teilberichten.

## Django 6.0: thematischer Abgleich

Quelle: [Django 6.0 Release Notes](https://docs.djangoproject.com/en/6.0/releases/6.0/). Die Tabelle nennt die geprüften Themen; ausführliche API-Anforderungen werden in den Teilberichten zusätzlich mit Referenzdokumentation belegt.

| Thema | Ergebnis im Projekt |
| --- | --- |
| Python / Paketvoraussetzungen | R-01, D-01: Ausgangs- und Zwischenversion erfordern eine andere unterstützte Python-Grundlage. |
| Datenbankbackend-/Join-Hooks | Kein eigener Backend-/Hook-Code. |
| Entfernte `save`-, Constraint-, HTML-, Renderer- und Prefetch-Formen | Eigene Aufrufe geprüft; kein erforderlicher Ersatz gefunden. PY-01 und Negativliste. |
| Konverterregistrierung | PY-03: eigener Name `esc_ip`. |
| Primärschlüsselstandard | PY-02: bereits ausdrücklich festgelegt. |
| ORM-Ausdrücke, GeneratedField, Forced-Update, Aggregationen | Keine passende eigene Verwendung. |
| Geodaten / Oracle / alternative Datenbankversionen | Nicht im Projekt konfiguriert. |
| PostgreSQL-Spezialfelder/-Erweiterungen | Keine passende eigene Verwendung. |
| Mail / MIME / Argumentformen | Mail-Teilbericht: öffentliche, benannte Aufrufe; Inhalts-/Anhangstest erforderlich. |
| Admin / geerbte Authentifizierung | Auth-Teilbericht: geerbtes Verhalten und Anmeldung prüfen. |
| Static-Dateien / Startbefehle | `collectstatic` vorhanden; kein eigener Parser seiner Konsolenausgabe. B-02/B-03. |
| Templates / Paginierung | Vorhandene Templates und Paginator geprüft; kein passender problematischer Aufruf. |
| CSP / Template-Partials / Tasks / AsyncPaginator | Optionale Funktionen; bisher nicht eingesetzt. |
| Migrations-/Serialisierungszusätze | Keine passenden eigenen Spezialoperationen. Schemaaufbau bleibt B-01. |
| Deprecations: Mail, ADMINS/MANAGERS, urlize, Aggregate, Krypto-/Feld-Hooks | Keine zusätzlichen eigenen Treffer außerhalb der separat dokumentierten Mail-Konfiguration. |

## Django 6.1: thematischer Abgleich

Quelle: [Django 6.1 Release Notes](https://docs.djangoproject.com/en/6.1/releases/6.1/).

| Thema | Ergebnis im Projekt |
| --- | --- |
| Python / Datenbankvoraussetzungen | R-01/R-03: Ziel unterstützt Python 3.15; PostgreSQL 17.2 erfüllt das Minimum. |
| Systemchecks | R-02: Startscript verwendet den betroffenen Aufruf. |
| Mailers / Mail-Deprecations | Auth-/Mailbericht: vorhandene Konfiguration betroffen; künftige Anpassung und bedingte Deploy-Prüfung. |
| Admin-Oberfläche / Aktionen / interne Hooks | Geerbte Oberfläche prüfen; keine eigenen betroffenen Overrides. |
| Auth / RemoteUser / Login-Fallback | Kein eigener RemoteUser- oder entfernter Login-Aufruf; LDAP bleibt Abhängigkeitsprüfung. |
| Querysets / SQL-Aliase / JSON / BinaryField / from_db | Kein passender eigener Spezialgebrauch. |
| Datenbankbackend- und GIS-Hooks | Keine eigene Implementierung. |
| Auswahlfelder / BLANK_CHOICE | Formularanzeige prüfen; keine eigene alte Konstante. |
| Signed Cookies / Cache-Varianten | Keine eigenen entsprechenden API-Aufrufe oder Seiten-Cache-Konfiguration. Anmeldung/Sitzung weiterhin prüfen. |
| File / Multipart / Base64 | Kein eigener Django-File-Wahrheitswert oder Parser; API-Eingaben gezielt prüfen. |
| Signale / Fixtures / Serialisierung | Keine eigenen Signalempfänger oder entsprechenden Serialisierungsaufrufe. |
| Fetch-Modi / DB-on-delete / UUID-Funktionen / zusätzliche Aggregate | Optionale Funktionen; kein Einbau erforderlich. |
| Templates / CSP / doppelte Punkte | Template-Inventur ohne entsprechenden problematischen Treffer. |
| Entfernte Finder- und Aggregatparameter | Keine passende eigene Verwendung. |
| Übrige Deprecations: ORM, Admin, Krypto, savepoint | Eigene Symbole/Overrides ohne Treffer. |

## Patch-Release-Notes

Auch Rückkorrekturen und Sicherheitsänderungen innerhalb der Release-Serien wurden abgeglichen. Die folgenden knappen Einordnungen beziehen sich auf den Projektcode; sie sind keine vollständige Sicherheitsprüfung des Systems.

| Veröffentlichung und gelesene Quelle | Projektbezug / Folgerung |
| --- | --- |
| [5.2.19](https://docs.djangoproject.com/en/6.1/releases/5.2.19/) | Einziger nach 5.2.18 aufgeführter 5.2-Patch. Upload-/Cache-/GIS-Themen: kein eigener GIS-/Seiten-Cache-Code; Standardparser und Drittanbieter bleiben beteiligt. Für den Ausgangsstand aktuellen Patch einplanen. |
| [6.0.1](https://docs.djangoproject.com/en/6.1/releases/6.0.1/) | Keine eigenen `bulk_create`-, Querystring-, M2M-Umbenennungs-, LazyNonce- oder übersetzten Routen-Aufrufe. Admin erbt Korrekturen. |
| [6.0.2](https://docs.djangoproject.com/en/6.1/releases/6.0.2/) | Keine eigenen mod_wsgi-, GIS-, HTML-Truncator- oder FilteredRelation-Verwendungen. Betrieb ist WSGI; Parser/Admin-Korrekturen über gepatchte Version übernehmen. |
| [6.0.3](https://docs.djangoproject.com/en/6.1/releases/6.0.3/) | Kein eigener URLField oder Lookup-Override; Dateirechte/collectstatic beim Start mitprüfen. Python- und Admin-Korrekturen übernehmen. |
| [6.0.4](https://docs.djangoproject.com/en/6.1/releases/6.0.4/) | Keine eigene ASGI-Sonderauthentifizierung, GenericInline- oder `list_editable`-Konfiguration. Standard-Upload-/Admin-Verhalten bleibt Prüfbereich. |
| [6.0.5](https://docs.djangoproject.com/en/6.1/releases/6.0.5/) | Keine aktive eigene Seiten-Cache-Schicht oder Admin-Pagination-Overrides. Keine Sonderbehandlung wegen Paketnamen nötig; Warnungen beim späteren Test sichtbar machen. |
| [6.0.6](https://docs.djangoproject.com/en/6.1/releases/6.0.6/) | Echtes SMTP nutzt TLS; kein eigener `fail_silently=True`-Aufruf. TLS-Fehler gezielt prüfen. Keine eigene Signed-Cookie-/Seiten-Cache-Verwendung gefunden. |
| [6.0.7](https://docs.djangoproject.com/en/6.1/releases/6.0.7/) | Keine eigene GIS-/DomainNameValidator-Verwendung. Benutzerformulare verwenden Textpasswörter, keine eigenen Byte-Passwortaufrufe. |
| [6.0.8](https://docs.djangoproject.com/en/6.0/releases/6.0.8/) | Keine eigenen GIS-/URLField-/set_language-/bulk_create-Stellen. Transitive sqlparse-Kompatibilität beim Paketstand berücksichtigen. |
| [6.0.9](https://docs.djangoproject.com/en/6.1/releases/6.0.9/) | Kein eigener Headerparser, GIS- oder editierbarer Model-Formset-Primärschlüssel. DRF nutzt HTTP-Eingaben: gültige/ungültige Header und Formate prüfen. |
| [6.0.10](https://docs.djangoproject.com/en/6.1/releases/6.0.10/) | Keine GIS-/Seiten-Cache-Konfiguration. Eigenes Benutzermodell erbt abstrakt, nicht über konkrete mehrteilige Vererbung. Admin-Ansicht ohne Änderungsrecht dennoch prüfen. |
| [6.1.1](https://docs.djangoproject.com/en/6.1/releases/6.1.1/) | Keine eigenen komplexen Querysets, Prefetch/from_db-Overrides, DB-on-delete-Änderungen oder doppelten Template-Punkte. Geerbte Admin-/Formulardarstellung prüfen. |
| [6.1.2](https://docs.djangoproject.com/en/6.1/releases/6.1.2/) | Keine eigenen GIS-, TupleIn-, UUID4-, FETCH_PEERS- oder betroffenen Spezialfeld-Aufrufe. Angepasste Parser wirken auch indirekt über HTTP/DRF. |
| [6.1.3](https://docs.djangoproject.com/en/6.1/releases/6.1.3/) | Zielpatch: Python-3.15-Unterstützung und Framework-Korrekturen. Keine eigenen FETCH_PEERS-/YAML-Serializer-Aufrufe gefunden; PyYAML-Nutzung bei Firewall-Regelerzeugung ist davon zu unterscheiden. |

Die zwischenzeitlichen 6.0-Versionen sind nicht als einzelne Teststationen vorgeschlagen: Ein möglicher Zwischenhalt ist die aktuelle 6.0.10. Ebenso direkt den aktuellen 6.1-Patch 6.1.3 verwenden. Das folgt der [offiziellen Upgrade-Anleitung](https://docs.djangoproject.com/en/6.1/howto/upgrade-version/).

## Zusätzliche Querschnittsprüfung

- Die projektweite Suche nach Cache-Middleware/-Dekoratoren, eigener Signed-Cookie-Verwendung, GIS, JSONField/ArrayField/BinaryField, eigenen Signalen, RawSQL und Spezial-Querysets ergab keine entsprechenden eigenen Treffer. Das gilt ausdrücklich nicht für den fremden Paketcode.
- Das einzige eingecheckte eigene JavaScript, `main/static/js/script.js`, sortiert Tabellen im Browser. Es enthält keinen eigenen HTTP-/CSRF-/Anmeldepfad.
- Die API hängt von DRF und dessen Standardparsern ab; fehlende eigene Parser-Overrides bedeuten deshalb nicht, dass Header-/Multipart-Änderungen grundsätzlich ohne Einfluss bleiben.
- Die für 6.0/6.1 entfernten API-Formen wurden zusätzlich mit der Deprecation-Timeline abgeglichen. Frühere Hinweise sind über ihre Entfernung im Zielzeitraum berücksichtigt; es wurde kein vollständiger Audit aller historischen Django-Versionen durchgeführt.

## Offene Nachweise nach dieser Untersuchung

Paketauflösung und Imports, saubere Datenbankeinrichtung, tatsächliche Anmeldung und Berechtigungen, vollständige Scanner-Auswertung, benötigte echte Dienste, HTTP-/HTTPS-Betriebsweg und geplante Befehle bleiben auszuführen. Sie sind Folgeprüfungen; die Dokumentations-/Quellcodeprüfung behauptet deren Erfolg nicht.
