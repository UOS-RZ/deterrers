from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.urls import reverse


# Beide Admin-Anfragen sollen im Test direkt bei der jeweiligen View ankommen.
@override_settings(SECURE_SSL_REDIRECT=False, MAINTENANCE_MODE=False)
class AdminUserCreationTests(TestCase):
    # Django legt die gemeinsamen Testdaten einmal pro Klasse an.
    @classmethod
    def setUpTestData(cls):
        # Ein Superuser hat die Berechtigung, weitere Benutzer im Admin anzulegen.
        cls.admin = get_user_model().objects.create_superuser(
            # Das Konto ist nur für die Tests bestimmt.
            username="test-admin",
            # Dieses Passwort gehört ausschließlich zum Testkonto.
            password="Admin-test-password-73!",
        )

    # Vor jedem Test bekommt der Client eine Admin-Sitzung und die URL des Formulars.
    def setUp(self):
        # Das ModelBackend verwendet das Testkonto aus der Django-Datenbank.
        self.client.force_login(self.admin, backend="django.contrib.auth.backends.ModelBackend")
        # reverse löst die Admin-Route zum Anlegen eines Benutzers auf.
        self.add_url = reverse("admin:user_myuser_add")

    # Prüft Formular und Speicherung für ein Konto mit lokalem Passwort.
    def test_add_user_with_local_password(self):
        # Öffnet zuerst das leere Formular.
        response = self.client.get(self.add_url)
        # Das Formular soll mit HTTP 200 antworten und ein E-Mail-Feld enthalten.
        self.assertContains(response, 'name="email"')

        # Derselbe Wert wird beim Speichern und für die Passwortprüfung verwendet.
        password = "Local-test-password-47!"
        # Sendet das ausgefüllte Formular an die Admin-View.
        response = self.client.post(self.add_url, {
            # Dieser Benutzername identifiziert das neu angelegte Konto.
            "username": "test-local-user",
            # Die Testadresse soll in der Datenbank gespeichert werden.
            "email": "local@example.invalid",
            # Aktiviert die Vergabe eines lokal nutzbaren Passworts.
            "usable_password": "true",
            # password1 enthält das gewählte Passwort.
            "password1": password,
            # password2 bestätigt die Eingabe mit demselben Wert.
            "password2": password,
        })

        # Der Django-Admin antwortet nach erfolgreichem Speichern mit einer Weiterleitung.
        self.assertEqual(response.status_code, 302)
        # Lädt das neue Konto aus der Testdatenbank.
        user = get_user_model().objects.get(username="test-local-user")
        # Prüft, dass die View die eingegebene Adresse gespeichert hat.
        self.assertEqual(user.email, "local@example.invalid")
        # Prüft das Passwort über Djangos Passwortverifikation.
        self.assertTrue(user.check_password(password))

    # Prüft, dass ein Konto ohne lokales Passwort angelegt werden kann.
    def test_add_user_without_local_password(self):
        # Sendet das Formular für ein Konto, dessen Passwort lokal deaktiviert ist.
        response = self.client.post(self.add_url, {
            # Dieser Benutzername identifiziert das im zweiten Test angelegte Konto.
            "username": "test-directory-user",
            # Das Admin-Formular braucht für diese Auswahl keine Passwortfelder.
            "usable_password": "false",
        })

        # Auch dieser gültige Antrag soll mit einer Weiterleitung enden.
        self.assertEqual(response.status_code, 302)
        # Lädt das angelegte Konto aus der Testdatenbank.
        user = get_user_model().objects.get(username="test-directory-user")
        # Django soll für dieses Konto kein lokal nutzbares Passwort gespeichert haben.
        self.assertFalse(user.has_usable_password())
