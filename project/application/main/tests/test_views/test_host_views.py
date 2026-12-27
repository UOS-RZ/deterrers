# patch ersetzt externe Abhängigkeiten, call beschreibt die erwarteten Aufrufe.
from unittest.mock import call, patch
# uuid4 erzeugt für den Routentest eine gültige Regel-ID.
from uuid import uuid4

# get_messages liest die Meldungen, die Django am Request ablegt.
from django.contrib.messages import get_messages
# Client erzeugt Testanfragen, TestCase stellt eine Testdatenbank bereit.
from django.test import Client, TestCase, override_settings
# reverse baut eine URL aus ihrem Namen und den Routenparametern.
from django.urls import reverse

# Die Aufzählungstypen entsprechen den Werten, die die Views verarbeiten.
from main.core.contracts import (
    # Dieser Typ legt das Protokoll einer Firewall-Regel fest.
    HostBasedPolicyProtocol,
    # Dieser Typ legt die erlaubte Quelle einer Firewall-Regel fest.
    HostBasedPolicySrc,
    # Dieser Typ bezeichnet das Firewall-System des Hosts.
    HostFW,
    # Dieser Typ beschreibt das Dienstprofil mit seinen Standardregeln.
    HostServiceProfile,
    # Dieser Typ beschreibt den Zustand des Hosts.
    HostStatus,
)
# Für den Beispielhost und seine Regeln verwenden wir die echte Anwendungslogik.
from main.core.host import MyHost
# Das Benutzermodell liefert das Testkonto für Sitzung und Berechtigungen.
from user.models import MyUser


# HTTPS-Weiterleitung und Wartungsmodus sollen die Testanfragen nicht abfangen.
@override_settings(SECURE_SSL_REDIRECT=False, MAINTENANCE_MODE=False)
# Die Host-Views verwenden Benutzer und Sitzungen aus der Testdatenbank.
class HostViewTests(TestCase):
    # Diese Adresse stammt aus einem für Dokumentation reservierten IPv4-Bereich.
    ipv4 = "192.0.2.10"
    # Der Name dient als gemeinsames Abteilungs-Tag in mehreren Testfällen.
    department = "example-department"

    # Django ruft diese Methode für die gesamte Testklasse auf.
    @classmethod
    # Die gemeinsamen Daten werden einmal angelegt und stehen jedem Test zur Verfügung.
    def setUpTestData(cls):
        # create_user speichert ein echtes Konto in der Testdatenbank.
        cls.user = MyUser.objects.create_user(
            # Der Benutzer hat eine Testadresse und braucht für force_login kein Passwort.
            "host-admin", "admin@example.invalid", None
        )

    # setUp läuft vor jedem einzelnen Testfall.
    def setUp(self):
        # force_login erzeugt eine angemeldete Sitzung im Testclient.
        self.client.force_login(
            # Das explizite ModelBackend hält die Anmeldung unabhängig von LDAP.
            self.user, backend="django.contrib.auth.backends.ModelBackend"
        )
        # Jeder Test bekommt einen neuen Host, damit Änderungen isoliert bleiben.
        self.host = MyHost(
            # Die feste ID steht für den Datensatz des Hosts im IPAM.
            entity_id=42,
            # Der Beispielhost verwendet dieselbe IPv4-Adresse wie die Test-URLs.
            ipv4_addr=self.ipv4,
            # Eine leere MAC-Adresse genügt für diese Tests.
            mac_addr="",
            # Anfangs ist der angemeldete Benutzer der einzige Admin des Hosts.
            admin_ids={self.user.username},
            # Der Host beginnt im Zustand „nicht registriert“.
            status=HostStatus.UNREGISTERED,
            # Die Regelliste ist zu Beginn leer.
            host_based_policies=[],
        )

        # Ersetzt den IPAM-Wrapper dort, wo die Views ihn verwenden. Der Patch endet nach dem Test.
        ipam_wrapper = self.enterContext(patch("main.views.IPAMWrapper"))
        # Die Variable nach „with … as ipam“ enthält den Rückgabewert von __enter__.
        self.ipam = ipam_wrapper.return_value.__enter__.return_value
        # Der Standardfall simuliert einen erfolgreichen Verbindungsaufbau.
        self.ipam.enter_ok = True
        # IPAM erkennt den Testbenutzer standardmäßig als Admin.
        self.ipam.is_admin.return_value = True
        # Die Abteilungsabfrage liefert das gemeinsame Test-Tag.
        self.ipam.get_department_to_admin.return_value = self.department
        # Eine Abfrage nach der IP-Adresse liefert unseren Beispielhost.
        self.ipam.get_host_info_from_ip.return_value = self.host
        # IPAM liefert für die aktuellen Host-Tags eine eigene Kopie zurück.
        self.ipam.get_direct_admin_names.side_effect = lambda host: host.admin_ids.copy()
        # Die Host-Liste ist leer, bis ein Test eigene Einträge vorgibt.
        self.ipam.get_hosts_of_admin.return_value = []
        # Speicheraufrufe melden standardmäßig Erfolg.
        self.ipam.update_host_info.return_value = True

        # Auch der Scanner-Wrapper wird an seiner Verwendungsstelle ersetzt.
        scanner_wrapper = self.enterContext(patch("main.views.ScannerWrapper"))
        # Die Views erhalten den Mock über den Context Manager des Wrappers.
        self.scanner = scanner_wrapper.return_value.__enter__.return_value
        # Die simulierte Scannerverbindung steht standardmäßig zur Verfügung.
        self.scanner.enter_ok = True
        # Wir behalten den Mock für spätere Aufrufprüfungen.
        self.set_host_online = self.enterContext(
            # Der Patch verhindert eine echte Änderung an der Perimeter-Firewall.
            patch("main.views.set_host_online")
        )
        # Auch das Sperren eines Hosts soll als Aufruf prüfbar sein.
        self.set_host_offline = self.enterContext(
            # Dieser Patch fängt den Aufruf ab, der einen Host offline nimmt.
            patch("main.views.set_host_offline")
        )

    # Die Hilfsfunktion baut standardmäßig die Detail-URL des Beispielhosts.
    def host_url(self, view_name="host_detail", **kwargs):
        # Weitere Routenparameter, etwa ein Tab oder eine Regel-ID, kommen aus kwargs.
        return reverse(view_name, kwargs={"ipv4": self.ipv4, **kwargs})

    # Prüft die Anmeldepflicht an der Host-Detailseite.
    def test_host_detail_requires_login(self):
        # Ermittelt die URL, die der anonyme Besucher ursprünglich aufruft.
        url = self.host_url()

        # Ein neuer Client hat keine Sitzung. Der Client aus setUp ist bereits angemeldet.
        response = Client().get(url)

        # Prüft Status und Ziel der Weiterleitung.
        self.assertRedirects(
            # next enthält die ursprüngliche Host-URL für die Rückkehr nach der Anmeldung.
            response, f"{reverse('login')}?next={url}",
            # Die Login-Seite wird für diese Prüfung nicht zusätzlich abgerufen.
            fetch_redirect_response=False,
        )
        # Die View soll den anonymen Request vor der Host-Abfrage abfangen.
        self.ipam.get_host_info_from_ip.assert_not_called()

    # Prüft die API-Grenze für die sechs schreibenden Host-Aktionen.
    def test_mutating_host_actions_require_post(self):
        # Sammelt die URLs, die kein GET akzeptieren sollen.
        urls = [
            # Route für das Anmelden eines Hosts.
            self.host_url("register_host"),
            # Route für das Anstoßen eines Scans.
            self.host_url("scan_host"),
            # Route für das Sperren eines Hosts.
            self.host_url("block_host"),
            # Route für das Entfernen eines Hosts.
            self.host_url("remove_host"),
            # Die Löschroute braucht eine gültige UUID. Eine vorhandene Regel braucht sie hier nicht.
            self.host_url("delete_rule", rule_id=uuid4()),
            # Auch das Entfernen einer Admin-Zuordnung ist eine schreibende Aktion.
            self.host_url(
                # Die Route erwartet den Namen des zu entfernenden Admins.
                "remove_admin_from_host", admin_name=self.user.username
            ),
        ]
        # Sendet dieselbe HTTP-Methode an alle gesammelten URLs.
        for url in urls:
            # subTest zeigt bei einem Fehler die konkrete URL an.
            with self.subTest(url=url):
                # Löst die Aktion mit der unerlaubten Methode GET aus.
                response = self.client.get(url)

                # Der Status 405 bedeutet, dass die Methode für diese Route nicht erlaubt ist.
                self.assertEqual(response.status_code, 405)
                # Der Allow-Header soll POST als erlaubte Methode nennen.
                self.assertEqual(response.headers["Allow"], "POST")
        # Keine der abgewiesenen Anfragen soll einen Host laden.
        self.ipam.get_host_info_from_ip.assert_not_called()

    # Prüft beide Arten der Host-Berechtigung.
    def test_host_detail_allows_direct_and_department_admins(self):
        # Prüft den persönlichen Admin-Tag und den Abteilungs-Tag getrennt.
        for admin_tag in (self.user.username, self.department):
            # Der Tag erscheint bei einem Fehler in der Testausgabe.
            with self.subTest(admin_tag=admin_tag):
                # Der Host hat in jedem Durchlauf genau den ausgewählten Tag.
                self.host.admin_ids = {admin_tag}

                # Ruft als angemeldeter Benutzer die Detailseite auf.
                response = self.client.get(self.host_url())

                # assertContains prüft standardmäßig Status 200 und die IP-Adresse im Response-Text.
                self.assertContains(response, self.ipv4)
                # Prüft, dass Django das erwartete Detail-Template gerendert hat.
                self.assertTemplateUsed(response, "host/detail.html")
                # Der Kontext soll dieselbe Host-Instanz enthalten, die IPAM geliefert hat.
                self.assertIs(response.context["host_detail"], self.host)
                # Der Kontext soll die Bearbeitungsaktion freigeben.
                self.assertTrue(response.context["can_update"])
                # Der Mock soll zuletzt mit der IPv4-Adresse aus der Route aufgerufen worden sein.
                self.ipam.get_host_info_from_ip.assert_called_with(self.ipv4)

    # Prüft den HTTP-Status für einen fehlenden und einen fremden Host.
    def test_host_detail_returns_404_for_missing_or_inaccessible_host(self):
        # Weder der Benutzer noch seine Abteilung haben diesen Admin-Tag.
        self.host.admin_ids = {"other-admin"}
        # None simuliert einen fehlenden Host. Das zweite Ergebnis simuliert einen fremden Host.
        for host in (None, self.host):
            # Kennzeichnet den Testdurchlauf anhand der Existenz des Hosts.
            with self.subTest(host_exists=host is not None):
                # Legt die IPAM-Antwort für diesen Durchlauf fest.
                self.ipam.get_host_info_from_ip.return_value = host

                # Schickt in beiden Fällen dieselbe Detailanfrage.
                response = self.client.get(self.host_url())

                # Die Antwort soll in beiden Fällen 404 sein.
                self.assertEqual(response.status_code, 404)

    # Trennt einen Dienstfehler von einem fehlenden Host.
    def test_host_detail_returns_500_when_ipam_is_unavailable(self):
        # Simuliert einen fehlgeschlagenen Eintritt in die IPAM-Verbindung.
        self.ipam.enter_ok = False

        # Ruft die Detailseite bei ausgefallenem IPAM auf.
        response = self.client.get(self.host_url())

        # Die View soll einen Serverfehler melden.
        self.assertEqual(response.status_code, 500)
        # Bei ausgefallener Verbindung darf keine Host-Abfrage stattfinden.
        self.ipam.get_host_info_from_ip.assert_not_called()

    # Prüft die Umwandlung gültiger Formulardaten in eine Firewall-Regel.
    def test_host_detail_saves_valid_firewall_rule(self):
        # Sendet eine Formularanfrage mit dem angemeldeten Client.
        response = self.client.post(
            # Ruft im Detailbereich den Tab für die Host-Firewall auf.
            self.host_url(tab="host"),
            # Die Regel erlaubt TCP von beliebigen Quellen für einen Port und einen Portbereich.
            {"subnet": "ANY", "ports": "443,8000:8010", "protocol": "TCP"},
        )

        # Nach erfolgreicher Verarbeitung rendert die Detail-View wieder die Seite.
        self.assertEqual(response.status_code, 200)
        # Der genau eine Eintrag zeigt, dass die Regel hinzugefügt wurde.
        self.assertEqual(len(self.host.host_based_policies), 1)
        # Liest die erzeugte Regel für die Prüfung ihrer Eigenschaften.
        rule = self.host.host_based_policies[0]
        # ANY aus dem Formular soll als entsprechender Quelltyp gespeichert sein.
        self.assertEqual(rule.allow_src, HostBasedPolicySrc.ANY)
        # TCP soll als Protokoll der Regel gespeichert sein.
        self.assertEqual(rule.allow_proto, HostBasedPolicyProtocol.TCP)
        # Die Ports sollen als zwei Einträge erhalten bleiben.
        self.assertEqual(rule.allow_ports, {"443", "8000:8010"})
        # Die View soll den veränderten Host genau einmal an IPAM übergeben.
        self.ipam.update_host_info.assert_called_once_with(self.host)

    # Prüft die Formularvalidierung für einen Port außerhalb des gültigen Bereichs.
    def test_host_detail_rejects_invalid_firewall_rule(self):
        # Sendet eine neue Regel mit ungültigen Daten.
        response = self.client.post(
            # Öffnet per POST denselben Tab wie beim gültigen Fall.
            self.host_url(tab="host"),
            # 65536 überschreitet den größten gültigen Port 65535.
            {"subnet": "ANY", "ports": "65536", "protocol": "TCP"},
        )

        # Django rendert das Formular mit Fehlern und liefert dabei HTTP 200.
        self.assertEqual(response.status_code, 200)
        # Prüft die Fehlermeldung im Formular, das an das Template übergeben wurde.
        self.assertFormError(
            # Erwartet den konkreten Fehler am Feld ports.
            response.context["form"], "ports", "Invalid format for port list."
        )
        # Der Host darf keine Firewall-Regel erhalten haben.
        self.assertEqual(self.host.host_based_policies, [])
        # Die View darf den Host nicht zum Speichern an IPAM übergeben.
        self.ipam.update_host_info.assert_not_called()

    # Prüft einen fachlichen Fehler bei einem grundsätzlich gültigen Formular.
    def test_host_detail_rejects_redundant_firewall_rule(self):
        # Fügt direkt am Testhost eine bestehende Firewall-Regel hinzu.
        self.host.add_host_based_policy(
            # Die vorhandene TCP-Regel deckt Port 80 und Port 443 bereits ab.
            HostBasedPolicySrc.ANY, ["80", "443"], HostBasedPolicyProtocol.TCP
        )

        # Sendet anschließend ein Formular für eine weitere Regel.
        response = self.client.post(
            # Bearbeitet die Firewall im Host-Tab.
            self.host_url(tab="host"),
            # Dieselbe Quelle und dasselbe Protokoll machen die neue Freigabe für 443 redundant.
            {"subnet": "ANY", "ports": "443", "protocol": "TCP"},
        )

        # Das Formular mit der Fehlermeldung wird als normale Seite gerendert.
        self.assertEqual(response.status_code, 200)
        # Prüft die Meldung zu der Regel im Formular.
        self.assertFormError(
            # None steht für einen allgemeinen Formularfehler ohne Zuordnung zu einem Feld.
            response.context["form"], None, "Rule is redundant!"
        )
        # Genau die ursprünglich angelegte Regel soll noch vorhanden sein.
        self.assertEqual(len(self.host.host_based_policies), 1)
        # Der redundante Antrag soll keinen Speichervorgang auslösen.
        self.ipam.update_host_info.assert_not_called()

    # Prüft die numerische IP-Sortierung und den Rückfall auf die erste Seite.
    def test_hosts_list_sorts_addresses_and_falls_back_to_first_page(self):
        # Stellt einen zweiten Host für die Sortierprüfung bereit.
        earlier_host = MyHost(
            # Dieser Host bekommt einen eigenen IPAM-Datensatz.
            entity_id=43,
            # .2 kommt numerisch vor .10, obwohl es als Text danach sortiert würde.
            ipv4_addr="192.0.2.2",
            # Für die Sortierung ist keine MAC-Adresse erforderlich.
            mac_addr="",
            # Der zweite Host gehört ebenfalls zur Liste des angemeldeten Benutzers.
            admin_ids={self.user.username},
            # Der Status entspricht dem des ersten Beispielhosts.
            status=HostStatus.UNREGISTERED,
            # Auch dieser Host benötigt für den Test keine Firewall-Regel.
            host_based_policies=[],
        )
        # Der Mock liefert die Hosts absichtlich in umgekehrter Reihenfolge.
        self.ipam.get_hosts_of_admin.return_value = [self.host, earlier_host]

        # Der Wert invalid simuliert einen unbrauchbaren Seitenparameter in der URL.
        response = self.client.get(reverse("hosts_list"), {"page": "invalid"})

        # Falsche Seiteneingaben sollen zu einer erfolgreich gerenderten Seite führen.
        self.assertEqual(response.status_code, 200)
        # Prüft, welches Template Django für die Liste verwendet.
        self.assertTemplateUsed(response, "hosts_list.html")
        # Der Paginator soll Seite eins ausgewählt haben.
        self.assertEqual(response.context["page_obj"].number, 1)
        # Prüft die Reihenfolge der Hosts im Template-Kontext.
        self.assertEqual(
            # Die Umwandlung in eine Liste erlaubt den direkten Vergleich mit der erwarteten Reihenfolge.
            list(response.context["hosts_list"]), [earlier_host, self.host]
        )
        # Prüft, dass IPAM genau einmal nach den Hosts eines Admins gefragt wurde.
        self.ipam.get_hosts_of_admin.assert_called_once_with(
            # Die View soll den angemeldeten Benutzernamen für die Abfrage verwenden.
            self.user.username
        )

    # Prüft das Zuordnen eines Hosts zum ausgewählten Abteilungs-Tag.
    def test_hosts_list_adds_host_with_selected_department_tag(self):
        # Der Mock meldet über den Status 201, dass er die Zuordnung angelegt hat.
        self.ipam.add_admin_to_host.return_value = 201
        # Ermittelt die URL des Formulars für Host-Zuordnungen.
        url = reverse("hosts_list")

        # Sendet die ausgewählte Zuordnung per POST.
        response = self.client.post(
            # Die Formulardaten enthalten die Host-Adresse und das Abteilungs-Tag.
            url, {"ipv4_addr": self.ipv4, "admin_tag": self.department}
        )

        # Nach Erfolg soll die View zur Host-Liste zurückleiten.
        self.assertRedirects(response, url, fetch_redirect_response=False)
        # IPAM soll genau den Host zu der eingegebenen Adresse laden.
        self.ipam.get_host_info_from_ip.assert_called_once_with(self.ipv4)
        # Prüft, dass die Zuordnung genau einmal an IPAM übergeben wurde.
        self.ipam.add_admin_to_host.assert_called_once_with(
            # Erwartet das gewählte Abteilungs-Tag und den geladenen Host als Argumente.
            self.department, self.host
        )

    # Prüft die Rückmeldung, wenn IPAM einen Konflikt meldet.
    def test_hosts_list_reports_conflicting_admin_association(self):
        # Status 409 steht hier für einen Konflikt beim Anlegen der Zuordnung.
        self.ipam.add_admin_to_host.return_value = 409

        # Sendet den Zuordnungsantrag an Django.
        response = self.client.post(
            # Die Host-Liste verarbeitet dieses Formular.
            reverse("hosts_list"),
            # Die Formulardaten verknüpfen die Testadresse mit dem persönlichen Admin-Tag.
            {"ipv4_addr": self.ipv4, "admin_tag": self.user.username},
        )

        # Ein Fehler im Formular wird auf der Host-Liste angezeigt, die HTTP 200 liefert.
        self.assertEqual(response.status_code, 200)
        # Prüft die Rückmeldung an der gerenderten Form.
        self.assertFormError(
            # Die Konfliktmeldung gehört zum ganzen Formular, daher steht hier None.
            response.context["form"], None, "Conflict while adding host!"
        )

    # Prüft den Einstieg für einen bekannten IPAM-Benutzer ohne Rolle als Host-Admin.
    def test_hosts_list_redirects_ipam_user_without_admin_tag(self):
        # IPAM soll den Benutzer noch nicht als Admin erkennen.
        self.ipam.is_admin.return_value = False
        # Das Konto ist in IPAM bereits bekannt.
        self.ipam.user_exists.return_value = True

        # Ruft mit dieser Kombination die normale Host-Liste auf.
        response = self.client.get(reverse("hosts_list"))

        # Prüft die automatische Weiterleitung zum Einrichten der Admin-Rolle.
        self.assertRedirects(
            # Die Einrichtung selbst muss für die Prüfung des Ziels nicht abgerufen werden.
            response, reverse("hostadmin_init"), fetch_redirect_response=False
        )
        # Die View soll vor der Einrichtung keine Host-Liste aus IPAM laden.
        self.ipam.get_hosts_of_admin.assert_not_called()

    # Prüft das Absenden des Einrichtungsformulars für einen neuen Host-Admin.
    def test_hostadmin_init_creates_admin_for_selected_department(self):
        # Der Mock kennt den Benutzer.
        self.ipam.user_exists.return_value = True
        # Die Rolle ist vor der Einrichtung noch nicht vorhanden.
        self.ipam.is_admin.return_value = False
        # Liefert genau die Abteilung, die das Formular auswählen können soll.
        self.ipam.get_department_names.return_value = [self.department]
        # Simuliert eine erfolgreich von IPAM angelegte Admin-Zuordnung.
        self.ipam.create_admin.return_value = True

        # Sendet die gewählte Abteilung per POST.
        response = self.client.post(
            # Die Einrichtungsroute erhält die Abteilung als Formularfeld.
            reverse("hostadmin_init"), {"department": self.department}
        )

        # Prüft die Rückkehr zur Host-Liste nach der Einrichtung.
        self.assertRedirects(
            # Django soll das Weiterleitungsziel prüfen, ohne ihm zu folgen.
            response, reverse("hosts_list"), fetch_redirect_response=False
        )
        # Prüft den einzelnen Aufruf von create_admin.
        self.ipam.create_admin.assert_called_once_with(
            # Die Argumente sollen zum angemeldeten Benutzer und der gewählten Abteilung gehören.
            self.user.username, self.department
        )

    # Prüft, dass ein Dienstprofil die vorgesehenen Standardregeln erzeugt.
    def test_update_service_profile_saves_default_firewall_rules(self):
        # Sendet einen Antrag zur Änderung des Dienstprofils.
        response = self.client.post(
            # Diese Route verarbeitet Änderungen an den Host-Details.
            self.host_url("update_host_detail"),
            # value liefert den Formularwert des kombinierten HTTP- und SSH-Profils.
            {"service_profile": HostServiceProfile.HTTP_SSH.value},
        )

        # Erwartet die Weiterleitung nach der erfolgreichen Änderung.
        self.assertRedirects(
            # Die normale Detailseite des Hosts ist das Ziel.
            response, self.host_url(), fetch_redirect_response=False
        )
        # Prüft den neuen Zustand des Hosts.
        self.assertEqual(
            # Das Formular soll in das passende Dienstprofil umgewandelt worden sein.
            self.host.service_profile, HostServiceProfile.HTTP_SSH
        )
        # Vergleicht die Regelportmengen einschließlich ihrer Anzahl ohne feste Reihenfolge.
        self.assertCountEqual(
            # Liest für jede erzeugte Firewall-Regel die Menge erlaubter Ports aus.
            [rule.allow_ports for rule in self.host.host_based_policies],
            # Für SSH, HTTP und HTTPS werden die Ports 22, 80 und 443 erwartet.
            [{"22"}, {"80"}, {"443"}],
        )
        # Das neue Profil und die Regeln sollen zusammen gespeichert werden.
        self.ipam.update_host_info.assert_called_once_with(self.host)
        # Bei diesem noch nicht registrierten Host ist keine Online-Aktualisierung vorgesehen.
        self.set_host_online.assert_not_called()

    # Prüft den Fehlerpfad einer Profiländerung am bereits erreichbaren Host.
    def test_online_profile_change_reports_failed_perimeter_update(self):
        # Ein Online-Host führt in den Zweig für die Perimeter-Firewall.
        self.host.status = HostStatus.ONLINE
        # Ein bestehendes SSH-Profil stellt eine tatsächliche Profiländerung sicher.
        self.host.service_profile = HostServiceProfile.SSH
        # Simuliert eine fehlgeschlagene Perimeter-Aktualisierung.
        self.set_host_online.return_value = False

        # Schickt die Profiländerung an die View.
        response = self.client.post(
            # Verwendet dieselbe Update-Route wie beim erfolgreichen Fall.
            self.host_url("update_host_detail"),
            # Das neue Dienstprofil kombiniert HTTP und SSH.
            {"service_profile": HostServiceProfile.HTTP_SSH.value},
        )

        # Die View zeigt nach dem Fehler wieder die Seite mit dem Formular.
        self.assertEqual(response.status_code, 200)
        # Prüft, dass das Formular die Ursache des Fehlschlags meldet.
        self.assertFormError(
            # None kennzeichnet einen Fehler am gesamten Formular.
            response.context["form"], None,
            # Diese Meldung soll beim Fehlschlagen der Perimeter-Aktualisierung erscheinen.
            "Perimeter firewall could not be updated.",
        )
        # Die externe Aktualisierung soll einmal mit dem Host versucht worden sein.
        self.set_host_online.assert_called_once_with(self.host)
        # Die fehlgeschlagene Änderung soll keinen IPAM-Speicheraufruf auslösen.
        self.ipam.update_host_info.assert_not_called()

    # Prüft die erlaubte Ausnahme während eines laufenden Scans.
    def test_host_firewall_can_be_updated_during_scan(self):
        # UNDER_REVIEW repräsentiert hier einen Host, der gerade gescannt wird.
        self.host.status = HostStatus.UNDER_REVIEW

        # Sendet eine Änderung der lokalen Firewall-Auswahl.
        response = self.client.post(
            # Das Formular setzt als Firewall-System UFW.
            self.host_url("update_host_firewall"), {"fw": HostFW.UFW.value}
        )

        # Prüft die Weiterleitung nach der Änderung.
        self.assertRedirects(
            # Die View soll zum Firewall-Tab des Hosts zurückkehren.
            response, self.host_url(tab="host"), fetch_redirect_response=False
        )
        # Der Host soll den UFW-Aufzählungswert enthalten.
        self.assertEqual(self.host.fw, HostFW.UFW)
        # Die View soll die Änderung genau einmal an IPAM übergeben.
        self.ipam.update_host_info.assert_called_once_with(self.host)

    # Prüft, dass der Beispielhost ohne Dienstprofil nicht registriert wird.
    def test_registration_requires_a_service_profile(self):
        # Versucht die Registrierung per POST.
        response = self.client.post(self.host_url("register_host"))

        # Die View soll den Benutzer nach dem Versuch weiterleiten.
        self.assertRedirects(
            # Das Ziel ist die Detailseite desselben Hosts.
            response, self.host_url(), fetch_redirect_response=False
        )
        # Prüft, dass die Rückmeldung den Ablehnungsgrund enthält.
        self.assertIn(
            # Die Meldung nennt ein fehlendes Internet-Dienstprofil …
            "No internet service profile is selected "
            # … oder eine nicht öffentliche Host-Adresse als möglichen Grund.
            "or host IP address is not public.",
            # Wandelt die Django-Meldungen am ursprünglichen Request in Text um.
            [str(message) for message in get_messages(response.wsgi_request)],
        )
        # Der Host soll unregistriert bleiben.
        self.assertEqual(self.host.status, HostStatus.UNREGISTERED)
        # Die abgelehnte Registrierung darf keinen Registrierungsscan starten.
        self.scanner.create_registration_scan.assert_not_called()
        # Es soll keine Host-Änderung an IPAM übergeben werden.
        self.ipam.update_host_info.assert_not_called()

    # Prüft die während eines Scans gesperrten Aktionen.
    def test_scan_in_progress_prevents_incompatible_host_actions(self):
        # Setzt den Host in den Zustand eines laufenden Scans.
        self.host.status = HostStatus.UNDER_REVIEW
        # Ordnet jeder untersagten Aktion den erwarteten HTTP-Status zu.
        for view_name, status in (
            # Das Aktualisieren des Profils soll 404 liefern.
            ("update_host_detail", 404),
            # Ein weiterer Scan soll 404 liefern.
            ("scan_host", 404),
            # Das Sperren des Hosts soll 404 liefern.
            ("block_host", 404),
            # Das Entfernen des Hosts soll als Konflikt mit Status 409 abgewiesen werden.
            ("remove_host", 409),
        ):
            # Hängt an jeden Durchlauf den Namen der getesteten Route.
            with self.subTest(view_name=view_name):
                # Verwendet POST, damit die Anfrage bis zur fachlichen Sperre kommt.
                response = self.client.post(self.host_url(view_name))

                # Vergleicht den tatsächlichen mit dem für die Aktion erwarteten Status.
                self.assertEqual(response.status_code, status)
        # Es soll kein normaler Scan ausgelöst werden.
        self.scanner.create_ordinary_scan.assert_not_called()
        # Der Host soll über die Perimeter-Firewall nicht offline geschaltet werden.
        self.set_host_offline.assert_not_called()
        # Keiner der Versuche soll den Host speichern.
        self.ipam.update_host_info.assert_not_called()
        # Es soll auch keine Admin-Zuordnung entfernt werden.
        self.ipam.remove_admin_from_host.assert_not_called()

    # Prüft, dass beim Sperren eines Online-Hosts die Perimeter-Aktualisierung angestoßen wird.
    def test_block_host_requests_perimeter_update_for_online_host(self):
        # Markiert den Host als online, damit er gesperrt werden kann.
        self.host.status = HostStatus.ONLINE
        # Der Mock simuliert erfolgreiches Offline-Schalten.
        self.set_host_offline.return_value = True

        # Sendet den Sperrantrag per POST.
        response = self.client.post(self.host_url("block_host"))

        # Prüft die Weiterleitung nach der Sperre.
        self.assertRedirects(
            # Das erwartete Ziel ist die Host-Detailseite.
            response, self.host_url(), fetch_redirect_response=False
        )
        # Prüft genau einen Aufruf zum Offline-Schalten mit dem betroffenen Host.
        self.set_host_offline.assert_called_once_with(self.host)

    # Prüft, dass gezielt nur die angeforderte Firewall-Regel gelöscht wird.
    def test_delete_host_rule_preserves_other_rules(self):
        # Erzeugt die erste Regel, die der Test löschen wird.
        self.host.add_host_based_policy(
            # Die erste Regel erlaubt TCP auf Port 80.
            HostBasedPolicySrc.ANY, ["80"], HostBasedPolicyProtocol.TCP
        )
        # Erzeugt daneben eine zweite Regel, die erhalten bleiben soll.
        self.host.add_host_based_policy(
            # Die zweite Regel erlaubt TCP auf Port 443.
            HostBasedPolicySrc.ANY, ["443"], HostBasedPolicyProtocol.TCP
        )
        # Merkt sich die gelöschte und die verbleibende Regel getrennt.
        removed_rule, remaining_rule = self.host.host_based_policies

        # Sendet den Löschantrag per POST.
        response = self.client.post(
            # Die Regel-ID in der Route bezeichnet die zuerst angelegte Regel.
            self.host_url("delete_rule", rule_id=removed_rule.id)
        )

        # Prüft die Weiterleitung nach dem Löschen.
        self.assertRedirects(
            # Die Route soll zurück in den Firewall-Tab führen.
            response, self.host_url(tab="host"), fetch_redirect_response=False
        )
        # Im Host soll genau die zweite Regel verbleiben.
        self.assertEqual(self.host.host_based_policies, [remaining_rule])
        # Die View soll den Host mit der aktualisierten Regelliste einmal speichern.
        self.ipam.update_host_info.assert_called_once_with(self.host)

    # Prüft den Download einer generierten Firewall-Konfiguration.
    def test_firewall_config_is_served_as_download(self):
        # Wählt UFW, damit die Anwendung ein Bash-Skript erzeugt.
        self.host.fw = HostFW.UFW

        # Ruft die Download-Route mit GET auf.
        response = self.client.get(self.host_url("get_fw_config"))

        # Der Download soll erfolgreich sein.
        self.assertEqual(response.status_code, 200)
        # Prüft den HTTP-Header für den Dateidownload.
        self.assertEqual(
            # Content-Disposition steuert, wie der Browser den Inhalt behandelt.
            response.headers["Content-Disposition"],
            # Der Antwortheader soll einen Anhang mit dem erwarteten Dateinamen ankündigen.
            'attachment; filename="fw_config.sh"',
        )
        # Fügt die Byte-Blöcke der Streaming-Antwort zum Skriptinhalt zusammen.
        script = b"".join(response.streaming_content)
        # Prüft die erwartete erste Zeile für ein Bash-Skript.
        self.assertTrue(script.startswith(b"#!/bin/bash\n"))

    # Prüft die Download-Route für einen Host ohne Firewall-Auswahl.
    def test_firewall_config_returns_404_when_firewall_is_unconfigured(self):
        # Der Beispielhost aus setUp hat standardmäßig keine Firewall konfiguriert.
        response = self.client.get(self.host_url("get_fw_config"))

        # Ohne erzeugtes Skript soll die View HTTP 404 liefern.
        self.assertEqual(response.status_code, 404)

    # Prüft die Aufräumschritte beim Entfernen eines konfigurierten Online-Hosts.
    def test_remove_host_clears_configuration_and_admin_tags(self):
        # Ein Online-Host muss bei der Entfernung zuerst offline geschaltet werden.
        self.host.status = HostStatus.ONLINE
        # Konfiguriert eine vorher ausgewählte Host-Firewall.
        self.host.fw = HostFW.UFW
        # Hinterlegt ein vorher eingerichtetes Dienstprofil.
        self.host.service_profile = HostServiceProfile.SSH
        # Fügt neben dem persönlichen Tag ein zweites Admin-Tag hinzu.
        self.host.admin_ids.add(self.department)
        # Hinterlegt eine Regel, deren Entfernung der Test beobachten kann.
        self.host.add_host_based_policy(
            # Diese bestehende Regel erlaubt eingehendes TCP auf Port 22.
            HostBasedPolicySrc.ANY, ["22"], HostBasedPolicyProtocol.TCP
        )
        # Simuliert die erfolgreiche Aktualisierung der Perimeter-Firewall.
        self.set_host_offline.return_value = True

        # Diese Testfunktion ersetzt die erfolgreiche Tag-Entfernung durch IPAM.
        def remove_admin(tag, host):
            # Entfernt das übergebene Tag aus dem tatsächlichen Testhost.
            host.admin_ids.remove(tag)
            # Meldet der View eine erfolgreiche Entfernung zurück.
            return 200

        # side_effect ruft die Hilfsfunktion bei jedem Aufruf des Mocks auf.
        self.ipam.remove_admin_from_host.side_effect = remove_admin

        # Sendet den Antrag zur Entfernung des Hosts.
        response = self.client.post(self.host_url("remove_host"))

        # Prüft die Weiterleitung nach der Entfernung.
        self.assertRedirects(
            # Nach dem Entfernen soll die Host-Liste geöffnet werden.
            response, reverse("hosts_list"), fetch_redirect_response=False
        )
        # Die View soll den Online-Host einmal offline schalten lassen.
        self.set_host_offline.assert_called_once_with(self.host)
        # Der zurückgesetzte Host soll genau einmal gespeichert werden.
        self.ipam.update_host_info.assert_called_once_with(self.host)
        # Der Status soll wieder „nicht registriert“ sein.
        self.assertEqual(self.host.status, HostStatus.UNREGISTERED)
        # Die lokale Firewall-Auswahl soll leer sein.
        self.assertEqual(self.host.fw, HostFW.EMPTY)
        # Das zuvor gewählte Dienstprofil soll zurückgesetzt sein.
        self.assertEqual(self.host.service_profile, HostServiceProfile.EMPTY)
        # Die vorhandenen Firewall-Regeln sollen entfernt sein.
        self.assertEqual(self.host.host_based_policies, [])
        # Nach den simulierten Löschaufrufen soll kein Admin-Tag übrig sein.
        self.assertEqual(self.host.admin_ids, set())
        # Prüft beide Löschaufrufe unabhängig von der Reihenfolge der Tags.
        self.assertCountEqual(
            # Liest alle beim IPAM-Mock aufgezeichneten Löschaufrufe.
            self.ipam.remove_admin_from_host.call_args_list,
            # Definiert die vollständige Menge erwarteter Aufrufe.
            [
                # Der persönliche Tag des Testbenutzers soll entfernt worden sein.
                call(self.user.username, self.host),
                # Auch der Abteilungs-Tag soll entfernt worden sein.
                call(self.department, self.host),
            ],
        )

    # Prüft, dass der letzte Admin eines Hosts bestehen bleibt.
    def test_remove_admin_refuses_to_remove_the_last_admin(self):
        # Versucht, eine Admin-Zuordnung per POST zu löschen.
        response = self.client.post(
            # Baut die Löschroute aus Host-Adresse und Admin-Namen.
            self.host_url(
                # Der angemeldete Benutzer ist laut setUp der einzige Admin dieses Hosts.
                "remove_admin_from_host", admin_name=self.user.username
            )
        )

        # Prüft die Weiterleitung nach der abgewiesenen Änderung.
        self.assertRedirects(
            # Die View soll die allgemeine Host-Detailseite als Ziel angeben.
            response, self.host_url(tab="general"),
            # Der Test folgt der Weiterleitung nicht, damit er die Meldung am POST auswertet.
            fetch_redirect_response=False,
        )
        # Prüft, dass die View den Vorgang mit einer aussagekräftigen Meldung ablehnt.
        self.assertIn(
            # Erwartet die Meldung zur Schutzregel für den letzten Admin.
            "Cannot remove the last admin from a host.",
            # Liest die Meldungen des ursprünglichen POST-Requests als Text.
            [str(message) for message in get_messages(response.wsgi_request)],
        )
        # Die letzte Zuordnung darf nicht an IPAM zum Löschen übergeben werden.
        self.ipam.remove_admin_from_host.assert_not_called()

    # Prüft das erlaubte Entfernen eines einzelnen Tags bei mehreren Admins.
    def test_remove_admin_removes_the_requested_tag(self):
        # Der persönliche Admin-Tag aus setUp bleibt neben dem Abteilungs-Tag bestehen.
        self.host.admin_ids.add(self.department)
        # Simuliert für genau diese Operation eine erfolgreiche IPAM-Antwort.
        self.ipam.remove_admin_from_host.return_value = 200

        # Sendet den Löschantrag an die View.
        response = self.client.post(
            # Die Route soll gezielt den Abteilungs-Tag entfernen.
            self.host_url("remove_admin_from_host", admin_name=self.department)
        )

        # Prüft die Weiterleitung nach erfolgreicher Entfernung eines Tags.
        self.assertRedirects(
            # Das Ziel soll die allgemeine Host-Detailseite sein.
            response, self.host_url(tab="general"),
            # Der Response wird ohne Abruf des Ziels geprüft.
            fetch_redirect_response=False,
        )
        # Prüft, dass genau ein Auftrag zur Entfernung an IPAM ging.
        self.ipam.remove_admin_from_host.assert_called_once_with(
            # Übergeben werden sollen das ausgewählte Abteilungs-Tag und der Testhost.
            self.department, self.host
        )
