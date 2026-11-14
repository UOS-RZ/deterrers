# Teilprüfung: Python, ORM, Formulare, Views, API und URLs

Stand der Untersuchung: 11. November 2026. Quellcodeprüfung und unabhängige Gegenprüfung abgeschlossen; die Gegenprüfung ist in `REVIEW.md` dokumentiert.

## Ergebnis und Reichweite

In den untersuchten eigenen Python-Aufrufen wurde keine eindeutige Verwendung der hier überprüften, in Django 6.0/6.1 entfernten API-Formen gefunden. Das ist eine begründete Aussage über diese Such- und Prüfbereiche, kein Nachweis vollständiger Laufzeitkompatibilität. Abhängigkeiten können dieselben APIs intern benutzen.

Geprüft wurde der Arbeitsstand des neuen Worktrees mit HEAD `726dc4e846608cf12dbba41587e8a58f2fbfdcd1`. Anwendungsdateien wurden nicht geändert; kein Django-Prozess, Testlauf oder Dienst wurde gestartet. `.env`-Inhalte und die alten Upgrade-Worktrees wurden nicht gelesen.

Methoden: projektweite Symbolsuche in 63 Python-Dateien, Python-AST-Auswertung der Aufrufe, anschließendes Lesen der betroffenen Funktionen und Abgleich mit offiziellen Quellen. 31 Dateien besitzen direkte Django-/DRF-Imports. Zusätzlich wurden geerbte Modelle, indirekte Konfiguration und eigene URL-Konverter berücksichtigt. Symboltreffer wurden geprüft: Beispielsweise sind `union()` und `difference()` in den Synchronisationsbefehlen Operationen auf Python-Mengen, keine ORM-Abfragen.

## Konkrete Befunde und zugehörige Prüfungen

### PY-01 — Die vorhandenen Model.save-Aufrufe benötigen wegen der entfernten positionalen Form keine Anpassung

**Einstufung:** Für diese konkrete API-Änderung nicht betroffen; hohe Sicherheit im eigenen untersuchten Code.

Die gefundenen eigenen Aufrufe sind `new_vulnerability.save()`, `new_scan.save()` und `user.save()`. Sie übergeben keine positionalen Zusatzargumente. Es wurden auch keine eigenen `Model.save()`-/`asave()`-Überschreibungen gefunden.

**Stellen:** [main/views.py:134](/root/deterrers-django-neustart/project/application/main/views.py:134), [main/views.py:153](/root/deterrers-django-neustart/project/application/main/views.py:153), [user/models.py:23](/root/deterrers-django-neustart/project/application/user/models.py:23).

**Folgerung:** Diese Aufrufe nicht allein wegen des Versionswechsels umschreiben. Die Speicherung von Benutzer, Bericht und konkretem Schwachstellenfund bleibt ein erforderlicher Laufzeittest, insbesondere mit Datenbankrouter.

**Quelle:** [Django 6.0: entfernte Funktionen](https://docs.djangoproject.com/en/6.0/releases/6.0/#features-removed-in-6-0); [Model.save in der Zielversion](https://docs.djangoproject.com/en/6.1/ref/models/instances/#django.db.models.Model.save).

### PY-02 — Automatische Primärschlüssel sind bereits ausdrücklich konfiguriert

**Einstufung:** Für die Standardwertänderung nicht betroffen; tatsächliches Datenbankschema separat prüfen.

Die globalen Einstellungen sowie alle drei App-Konfigurationen legen `BigAutoField` ausdrücklich fest. Die Modelle in `vulnerability_mgmt` verwenden einfache Felder; `ScanReport.report_id` ist ein ausdrücklich festgelegter Text-Primärschlüssel. Ein automatischer Umbau dieses Primärschlüssels ist aus der Django-Standardänderung nicht abzuleiten.

**Stellen:** [settings.py:242](/root/deterrers-django-neustart/project/application/application/settings.py:242), [main/apps.py:5](/root/deterrers-django-neustart/project/application/main/apps.py:5), [user/apps.py:5](/root/deterrers-django-neustart/project/application/user/apps.py:5), [vulnerability_mgmt/apps.py:5](/root/deterrers-django-neustart/project/application/vulnerability_mgmt/apps.py:5), [vulnerability_mgmt/models.py:67](/root/deterrers-django-neustart/project/application/vulnerability_mgmt/models.py:67).

**Prüfung:** Migrationszustand und tatsächliche Spaltentypen der beiden Datenbanken beim späteren Baseline-Aufbau vergleichen; nicht aus der Quellcodekonfiguration auf bereits ausgeführte Migrationen schließen.

**Quelle:** [Django 6.0: DEFAULT_AUTO_FIELD](https://docs.djangoproject.com/en/6.0/releases/6.0/#default-auto-field-setting-now-defaults-to-bigautofield).

### PY-03 — Eigener URL-Konverter verwendet einen eigenen Namen

**Einstufung:** Kein erkennbarer Konflikt mit dem Verbot, vorhandene Konverter zu überschreiben.

`IPPathConverter` wird einmal unter `esc_ip` registriert. Er ersetzt keinen eingebauten Konverter. Seine Umwandlung zwischen Punkt- und Unterstrichnotation wird auch von `MyHost.get_absolute_url()` und mehreren Views verwendet. Es besteht daraus kein begründeter Bedarf, die URL-Struktur für Django 6 umzubenennen.

**Stellen:** [main/urls.py:6](/root/deterrers-django-neustart/project/application/main/urls.py:6), [main/urls.py:18](/root/deterrers-django-neustart/project/application/main/urls.py:18), [main/core/host.py:72](/root/deterrers-django-neustart/project/application/main/core/host.py:72).

**Prüfung:** URL-Erzeugung und Auflösung für eine gültige Host-IP; ungültige IP sowie Aufruf ohne Berechtigung. Tests, die URL-Module künstlich neu importieren, müssen die erneute Registrierung separat berücksichtigen.

**Quelle:** [Django 6.0: entfernte Funktionen](https://docs.djangoproject.com/en/6.0/releases/6.0/#features-removed-in-6-0).

### PY-04 — DRF-Kompatibilität muss an einer bestimmten Paketversion festgemacht werden

**Einstufung:** Offene Abhängigkeits-/Integrationsprüfung; kein belegter Fehler des eigenen Serializer-Codes.

Die API verwendet `Serializer`, eigene `Field`-Unterklassen, `@api_view`, Token-Authentifizierung und `IsAuthenticated`. Die Anforderung `djangorestframework` hat keine Versionsgrenze. Deshalb ist anhand dieser Datei nicht feststellbar, welches DRF tatsächlich installiert wird bzw. derzeit verwendet wird.

Die offizielle DRF-Veröffentlichung 3.18.0 nennt Django-6.1-Unterstützung. Für diesen Versionszweig sind außerdem Änderungen der Fehlerdarstellung bei List-Serializern und Korrekturen für Listenfelder dokumentiert. Eigene `many=True`-List-Serializer wurden hier nicht gefunden; das Projekt besitzt aber ausdrücklich `ListField`-Felder und PATCH-Endpunkte. Daraus folgt ein gezielter Prüffall, kein pauschaler Umbau der API.

**Stellen:** [requirements.txt:10](/root/deterrers-django-neustart/project/application/requirements.txt:10), [serializers.py:9](/root/deterrers-django-neustart/project/application/main/api/serializers.py:9), [serializers.py:102](/root/deterrers-django-neustart/project/application/main/api/serializers.py:102), [api_views.py:418](/root/deterrers-django-neustart/project/application/main/api/api_views.py:418), [api_views.py:592](/root/deterrers-django-neustart/project/application/main/api/api_views.py:592).

**Prüfung:** Unterstützte DRF-Version auswählen und festhalten; Token vorhanden/fehlend/ungültig, GET/POST/PATCH/DELETE, fehlende Felder, falsche Typen, ungültige IP und leere/fehlerhafte Listen prüfen. Für PATCH ausdrücklich nachweisen, welche vorhandenen Werte bei ausgelassenen Feldern erhalten bleiben.

**Quelle:** [Offizielle DRF-Release-Notes 3.18.0](https://www.django-rest-framework.org/community/release-notes/#3180).

### PY-05 — Erfolgreicher HTTP-Status genügt für die Scanner-Auswertung nicht als Testnachweis

**Einstufung:** Bestehende Architektur-/Testbesonderheit; keine neu nachgewiesene Django-6-Inkompatibilität.

Die Rückmelde-Views starten eigene Daemon-Threads und antworten sofort mit HTTP 200. Fehler innerhalb der Arbeit werden abgefangen und protokolliert. Auch die beiden Hilfsfunktionen zur Speicherung fangen Fehler ab. Ein Test ausschließlich auf HTTP 200 kann deshalb erfolgreich sein, obwohl kein Bericht oder Fund gespeichert wurde.

**Stellen:** [main/views.py:83](/root/deterrers-django-neustart/project/application/main/views.py:83), [main/views.py:142](/root/deterrers-django-neustart/project/application/main/views.py:142), [main/views.py:1375](/root/deterrers-django-neustart/project/application/main/views.py:1375); entsprechende weitere Rückmeldepfade beginnen bei [1387](/root/deterrers-django-neustart/project/application/main/views.py:1387) und [1519](/root/deterrers-django-neustart/project/application/main/views.py:1519).

**Prüfung:** Abschluss der Verarbeitung gezielt beobachten und gespeicherte Daten, Hoststatus und erwartete Aufrufe an die Gegenstellen prüfen. Bericht ohne Fund und Bericht mit konkretem Fund verwenden. Eigenständige Threads benötigen einen bewussten Testaufbau mit passenden Datenbankverbindungen.

**Modernisierung:** Das in Django 6.0 neue Tasks-System kann später eine Architekturentscheidung sein. Seine Einführung ist keine automatische Voraussetzung für das Upgrade; der bestehende Thread-Code wird durch die neue Funktion nicht pauschal ungültig. Quelle: [Tasks-Einführung](https://docs.djangoproject.com/en/6.0/releases/6.0/#background-tasks).

### PY-B01 — Bereits vorhandener falscher Rückgabewert im Download-Fehlerpfad

**Einstufung:** Statisch belegter bestehender Baseline-Fehler; getrennt von Upgrade-Anpassungen behandeln.

`get_fw_config()` gibt bei fehlendem erzeugtem Script `Http404()` zurück. Das ist ein Ausnahmeobjekt und keine HTTP-Antwort. Der zugehörige Generator kann ausdrücklich `None` liefern. Der Fehlerpfad sollte eine 404-Ausnahme auslösen oder eine passende Antwort liefern. Es wurde keine neue Django-Version als Ursache festgestellt.

**Stellen:** [main/views.py:1130](/root/deterrers-django-neustart/project/application/main/views.py:1130), [main/views.py:1141](/root/deterrers-django-neustart/project/application/main/views.py:1141), [rule_generator.py:409](/root/deterrers-django-neustart/project/application/main/core/rule_generator.py:409).

**Prüfung:** Download mit unterstütztem Firewalltyp und ohne erzeugbare Konfiguration auf dem Ausgangsstand prüfen und das gewünschte Fehlerverhalten festhalten. Eine gegebenenfalls nötige Reparatur als Baseline-Reparatur kennzeichnen.

## Übersicht überprüfter Änderungen ohne eigenen Treffer

Die Quellen für die folgenden Kürzel sind [R60](https://docs.djangoproject.com/en/6.0/releases/6.0/) und [R61](https://docs.djangoproject.com/en/6.1/releases/6.1/). Die Bewertung bezieht sich auf den eigenen Quellcode; eingebundene Pakete bleiben gesondert zu prüfen.

| Änderung / Suche | Quelle | Ergebnis im eigenen Code |
| --- | --- | --- |
| Positionale Constraint-Konstruktoren, `CheckConstraint(check=...)` | R60 | Keine Constraint-Verwendung gefunden. |
| `format_html()` ohne Formatargumente | R60 | Kein Aufruf gefunden. |
| Entfernte Übergangs-Formrenderer | R60 | Kein Import oder Konfigurationswert gefunden. |
| `URLField`-Schema, entferntes URL-Übergangssetting | R60 | Eigene Formulare verwenden IPv4-, Auswahl- und Textfelder; kein eigener `URLField`-Treffer. |
| Eigene Lookup-/Expression-/Backend-Hooks | R60/R61 | Keine eigenen Django-Datenbankbackends, SQL-Ausdrücke oder `as_sql`-Implementierungen gefunden. |
| `ForeignObject`-Join-Methoden | R60 | Keine Verwendung gefunden. |
| `ChoicesMeta`, `itercompat`, Oracle/GIS-Alt-APIs | R60 | Keine Verwendung gefunden. |
| `StringAgg`, `OrderableAggMixin`, Aggregat-`ordering` | R60/R61 | Keine eigenen ORM-Aggregate gefunden. |
| `GeneratedField`, Expression-Speicherung, Forced-Update-Ausnahme | R60 | Einfache Modellfelder; kein Forced-Update oder Expression-Wert beim Speichern gefunden. |
| `first()`/`last()` nach leerem `order_by()` | R61 | Keine entsprechenden ORM-Aufrufe gefunden. |
| Kombinierte Querysets und Default-Ordering | R61 | Keine ORM-Kombinationen und keine eigene `Meta.ordering`-Definition gefunden. Python-Mengenoperationen sind davon unabhängig. |
| Alias-Quoting und `RawSQL` | R61 | Keine eigenen `RawSQL`-/`annotate()`-/`extra()`-Aufrufe gefunden. |
| `JSONField`-/`ArrayField`-Nullwerte, `BinaryField`-Base64 | R61 | Entsprechende Modellfelder nicht vorhanden. JSON-Texte im Projekt sind `TextField`-Inhalte bzw. normale Python-Dictionaries. |
| `from_db(fetch_mode=...)`, `_is_pk_set` | R61 | Keine eigenen Überschreibungen gefunden. |
| Parameterloses `select_related()`, namenloses `values_list(flat=True)` | R61 | Keine eigenen Aufrufe gefunden. |
| `m2m_changed(raw=...)` | R61 | Keine eigenen Signalempfänger gefunden. |
| `File`-Wahrheitswert | R61 | Keine eigene Verwendung von `django.core.files.File` gefunden. Der Download verwendet `io.BytesIO` mit `FileResponse`. |
| Multipart-/Cache-Base64 | R61 | Keine eigenen Parser/Cache-Backends; API akzeptiert dennoch Eingaben über DRF. Ungültige Eingaben als Integrationsfälle prüfen. |
| `savepoint()` und Krypto-Standardalgorithmus | R61 | Keine eigenen Aufrufe gefunden. |
| Paginator-`orphans`-Deprecation | R60 | Paginator wird mit Liste und Seitengröße 200 ohne eigenes `orphans` aufgerufen. |

## Weitere gelesene Stellen

- [main/forms.py](/root/deterrers-django-neustart/project/application/main/forms.py:1): Formular-Initialisierung, eigene Portvalidierung und Auswahlfelder.
- [main/api/serializers.py](/root/deterrers-django-neustart/project/application/main/api/serializers.py:1): explizite Serializer-Felder und Validierungsfehler.
- [vulnerability_mgmt/models.py](/root/deterrers-django-neustart/project/application/vulnerability_mgmt/models.py:1): alle drei Modelle.
- [application/routers/db_router.py](/root/deterrers-django-neustart/project/application/application/routers/db_router.py:1): Datenbankrouting; Laufzeit-/Migrationsabgleich im Infrastrukturteilbericht.
- Alle eigenen Management-Befehle unter `main/management/commands/`: `BaseCommand`, `add_arguments()` und `handle(*args, **options)`; keine eigene Django-SQL-API gefunden.
- [hosts_list_view](/root/deterrers-django-neustart/project/application/main/views.py:347): Formulardaten, Berechtigung, Sortierung und Paginierung einer normalen Python-Liste.
- [get_fw_config](/root/deterrers-django-neustart/project/application/main/views.py:1077): Download mit `BytesIO`, Dateiname und Fehlerpfad.

## Abgrenzung und offene Punkte

Auth-, Mail- und Template-Details werden im dafür vorgesehenen Teilbericht bewertet. Die konkrete Wirkung von Release-Patches wird zusätzlich in der Gesamtübersicht des Hauptagenten abgeglichen. Aktuell installierte Drittanbieterpakete, Datenbankinhalte und tatsächliche Gegenstellen sind durch diese Quellcodeprüfung nicht bestätigt. Ein fehlender eigener Symboltreffer ist kein Kompatibilitätsnachweis für geerbten oder fremden Code.
