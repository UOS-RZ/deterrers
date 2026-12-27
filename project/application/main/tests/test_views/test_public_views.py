# patch ersetzt die Thread-Klasse, damit kein Hintergrundjob gestartet wird.
from unittest.mock import patch

# SimpleTestCase stellt den Testclient ohne Testdatenbank zur Verfügung.
from django.test import SimpleTestCase, override_settings
# reverse löst die Namen der öffentlichen URLs auf.
from django.urls import reverse


# Deaktiviert HTTPS-Weiterleitung und Wartungsmodus für diese lokalen Anfragen.
@override_settings(SECURE_SSL_REDIRECT=False, MAINTENANCE_MODE=False)
# Diese Tests brauchen keine angemeldete Sitzung und keine Datenbankzugriffe.
class PublicViewTests(SimpleTestCase):
    # Die Routennamen werden für erlaubte und unerlaubte Methoden wiederverwendet.
    scanner_alerts = (
        # Diese Route nimmt Meldungen zu Registrierungsscans entgegen.
        "scanner_registration_alert",
        # Diese Route nimmt Meldungen zu regulären Scans entgegen.
        "scanner_scan_alert",
        # Diese Route nimmt Meldungen zu periodischen Scans entgegen.
        "scanner_periodic_alert",
    )

    # Prüft, dass die Infoseite öffentlich erreichbar ist.
    def test_about_page_renders_without_login(self):
        # Löst die URL auf und ruft sie ohne Anmeldung mit GET auf.
        response = self.client.get(reverse("about"))

        # Prüft den HTTP-Status 200 und den sichtbaren Begrüßungstext.
        self.assertContains(response, "Welcome to Deterrers")
        # Prüft, dass Django das erwartete Info-Template verwendet.
        self.assertTemplateUsed(response, "about.html")

    # Prüft die Quittung und den geplanten Hintergrundstart für alle Scanner-Routen.
    def test_scanner_alerts_acknowledge_and_start_background_worker(self):
        # Schickt an jede Scanner-Route genau eine GET-Anfrage.
        for view_name in self.scanner_alerts:
            # Aktiviert für diesen Durchlauf die Testdiagnose und den Thread-Patch.
            with (
                # Bei einem Fehlschlag zeigt subTest den betroffenen Routennamen an.
                self.subTest(view_name=view_name),
                # Ersetzt Thread dort, wo die View ihn verwendet, für diesen Durchlauf.
                patch("main.views.Thread") as thread,
            ):
                # Ruft den jeweiligen Scanner-Endpunkt über die echte Django-Route auf.
                response = self.client.get(reverse(view_name))

                # Erwartet HTTP 200 und den Erfolgs-Text im Antwortinhalt.
                self.assertContains(response, "Success!")
                # Prüft start() am erzeugten Thread-Mock. Es läuft dabei keine Hintergrundarbeit.
                thread.return_value.start.assert_called_once_with()

    # Prüft, dass die öffentlichen GET-Routen POST zurückweisen.
    def test_get_only_public_views_reject_post(self):
        # Ein gemeinsamer Mock zeichnet für die gesamte Schleife alle Thread-Erzeugungen auf.
        with patch("main.views.Thread") as thread:
            # Testet die Infoseite, das API-Schema und alle drei Scanner-Routen.
            for view_name in ("about", "api_schema", *self.scanner_alerts):
                # Kennzeichnet fehlgeschlagene Prüfungen mit dem betroffenen Routennamen.
                with self.subTest(view_name=view_name):
                    # Sendet bewusst die unerlaubte HTTP-Methode.
                    response = self.client.post(reverse(view_name))

                    # Status 405 bedeutet, dass die Methode für diese Route nicht erlaubt ist.
                    self.assertEqual(response.status_code, 405)
                    # Der Allow-Header soll GET als erlaubte Methode nennen.
                    self.assertEqual(response.headers["Allow"], "GET")
        # Kein abgewiesener Request darf einen Thread erzeugt haben.
        thread.assert_not_called()
