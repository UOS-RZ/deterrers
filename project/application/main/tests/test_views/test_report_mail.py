# mail.outbox enthält die im Test abgefangenen Nachrichten.
from django.core import mail
# SimpleTestCase genügt, weil die Mail-Hilfsfunktion keine Datenbank braucht.
from django.test import SimpleTestCase, override_settings

# Importiert die interne Hilfsfunktion unter einem kurzen Namen für den Test.
from main.views import __send_report_email as send_report_email


# Der Django-Testläufer stellt die Outbox bereit. Die Absenderadresse legen wir fest.
@override_settings(DEFAULT_FROM_EMAIL="reports@example.invalid")
# Die Testklasse führt den Mail-Pfad ohne HTTP-Anfrage aus.
class ReportMailTests(SimpleTestCase):
    # Prüft den HTML-Anhang an der erzeugten Scanbericht-Mail.
    def test_report_mail_contains_html_attachment(self):
        # Der Umlaut im Beispiel-HTML prüft auch die Zeichenkodierung.
        report_html = "<p>Prüfbericht</p>"
        # Die Zieladresse ist ein Testwert aus der reservierten Domain .invalid.
        recipient = "recipient@example.invalid"

        # Ruft die Hilfsfunktion mit HTML, Betreff, Nachrichtentext und Empfängerliste auf.
        send_report_email(report_html, "Scanbericht", "Der Bericht ist im Anhang.", [recipient])

        # Erwartet genau eine in der Outbox abgefangene Nachricht.
        self.assertEqual(len(mail.outbox), 1)
        # Liest diese Nachricht für die Detailprüfungen aus.
        message = mail.outbox[0]
        # Vergleicht den gespeicherten Betreff mit dem übergebenen Text.
        self.assertEqual(message.subject, "Scanbericht")
        # Prüft die vollständige Empfängerliste.
        self.assertEqual(message.to, [recipient])

        # Durchläuft den MIME-Baum mit der gemeinsamen API von Django 5.2 und 6.1.
        attachments = [
            # Übernimmt die gefundenen MIME-Teile mit Anhang-Disposition.
            part
            # walk() besucht den Nachrichtentext und die Anhänge.
            for part in message.message().walk()
            # Die Disposition unterscheidet den Anhang vom Nachrichtentext.
            if part.get_content_disposition() == "attachment"
        ]
        # Die Nachricht soll genau einen Anhang enthalten.
        self.assertEqual(len(attachments), 1)
        # Wählt den Anhang für die Prüfung seiner Eigenschaften aus.
        attachment = attachments[0]
        # Der Empfänger soll die Datei unter dem Namen report.html erhalten.
        self.assertEqual(attachment.get_filename(), "report.html")
        # Prüft den MIME-Typ, mit dem Mailprogramme die Datei als HTML erkennen.
        self.assertEqual(attachment.get_content_type(), "text/html")
        # Dekodiert die MIME-Nutzdaten anhand der angekündigten Zeichenkodierung.
        html = attachment.get_payload(decode=True).decode(attachment.get_content_charset())
        # Entfernt MIME-bedingte Zeilenenden und vergleicht den HTML-Inhalt.
        self.assertEqual(html.rstrip("\r\n"), report_html)
