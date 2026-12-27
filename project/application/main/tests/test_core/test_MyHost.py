from ipaddress import IPv4Address

from django.test import SimpleTestCase
from django.urls import resolve, reverse

from main.core.contracts import (
    HostBasedPolicyProtocol,
    HostBasedPolicySrc,
    HostFW,
    HostServiceProfile,
    HostStatus,
)
from main.core.host import MyHost
from main.core.rule_generator import HostBasedPolicy


class MyHostTests(SimpleTestCase):
    def make_host(self, **overrides):
        values = {
            "entity_id": 42,
            "ipv4_addr": "192.0.2.10",
            "mac_addr": "02-00-00-00-00-01",
            "admin_ids": {"admin"},
            "status": HostStatus.UNREGISTERED,
            "host_based_policies": [],
        }
        values.update(overrides)
        return MyHost(**values)

    def test_normalizes_ipv4_and_entity_id(self):
        host = self.make_host(entity_id="42", ipv4_addr="192_0_2_10")

        self.assertEqual(host.entity_id, 42)
        self.assertEqual(host.ipv4_addr, IPv4Address("192.0.2.10"))
        self.assertEqual(host.get_ipv4_escaped(), "192_0_2_10")
        self.assertTrue(host.is_valid())

    def test_absolute_url_resolves_to_host_detail(self):
        url = self.make_host().get_absolute_url()

        self.assertEqual(
            url, reverse("host_detail", kwargs={"ipv4": "192.0.2.10"})
        )
        self.assertIn("/192_0_2_10/", url)
        self.assertEqual(resolve(url).kwargs["ipv4"], "192.0.2.10")

    def test_equality_hashing_and_sort_order_use_ipv4(self):
        host = self.make_host()
        same_address = self.make_host(entity_id=43, ipv4_addr="192_0_2_10")
        earlier_address = self.make_host(ipv4_addr="192.0.2.2")

        self.assertEqual(host, same_address)
        self.assertEqual(hash(host), hash(same_address))
        self.assertEqual(len({host, same_address, earlier_address}), 2)
        self.assertEqual(
            sorted([host, earlier_address]), [earlier_address, host]
        )

    def test_displays_host_summary_and_dns_names(self):
        dns_names = {"host.example.invalid", "alias.example.invalid"}
        host = self.make_host(
            status=HostStatus.ONLINE,
            service_profile=HostServiceProfile.HTTP_SSH,
            fw=HostFW.UFW,
            dns_rcs=dns_names,
        )

        self.assertCountEqual(
            host.get_dns_rcs_display().split(", "), dns_names
        )
        self.assertEqual(
            str(host),
            "IPv4: 192.0.2.10 Status: Online "
            "Service Profile: HTTP+SSH FW: UFW",
        )

    def test_validates_and_displays_host_choices(self):
        cases = (
            ("status", MyHost.get_status_display, {
                HostStatus.UNREGISTERED: "Unregistered",
                HostStatus.UNDER_REVIEW: "Under Review",
                HostStatus.BLOCKED: "Blocked",
                HostStatus.ONLINE: "Online",
                None: "Not available!",
            }),
            ("service_profile", MyHost.get_service_profile_display, {
                HostServiceProfile.HTTP: "HTTP",
                HostServiceProfile.SSH: "SSH",
                HostServiceProfile.HTTP_SSH: "HTTP+SSH",
                HostServiceProfile.MULTIPURPOSE: "Multipurpose",
                HostServiceProfile.EMPTY: "",
                None: "Not available!",
            }),
            ("fw", MyHost.get_fw_display, {
                HostFW.UFW: "UFW",
                HostFW.FIREWALLD: "FirewallD",
                HostFW.NFTABLES: "nftables",
                HostFW.EMPTY: "",
                None: "Not available!",
            }),
        )
        for field, get_display, choices in cases:
            for value, expected_display in choices.items():
                with self.subTest(field=field, value=value):
                    host = self.make_host(**{field: value})

                    self.assertEqual(host.is_valid(), value is not None)
                    self.assertEqual(get_display(host), expected_display)

    def test_rejects_invalid_ipv4_addresses(self):
        for ipv4 in ("", "192.0.2.256", "2001:db8::1"):
            with self.subTest(ipv4=ipv4):
                host = self.make_host(ipv4_addr=ipv4)

                self.assertIsNone(host.ipv4_addr)
                self.assertFalse(host.is_valid())

    def test_accepts_missing_mac_address(self):
        for mac in (None, ""):
            with self.subTest(mac=mac):
                self.assertTrue(self.make_host(mac_addr=mac).is_valid())

    def test_rejects_malformed_mac_addresses(self):
        for mac in ("02-00-00-00-01", "02-00-00-00-00-gg"):
            with self.subTest(mac=mac):
                self.assertFalse(self.make_host(mac_addr=mac).is_valid())

    def test_accepts_valid_policies_and_rejects_invalid_ones(self):
        policy = HostBasedPolicy(
            HostBasedPolicySrc.ANY, {"443"}, HostBasedPolicyProtocol.TCP
        )
        host = self.make_host(host_based_policies=[policy])

        self.assertTrue(host.is_valid())

        policy.id = "invalid-id"
        self.assertFalse(host.is_valid())

    def test_adds_new_policies_and_skips_redundant_ports(self):
        host = self.make_host()

        self.assertTrue(host.add_host_based_policy(
            HostBasedPolicySrc.ANY, ["80", "443"], HostBasedPolicyProtocol.TCP
        ))
        self.assertFalse(host.add_host_based_policy(
            HostBasedPolicySrc.ANY, ["443"], HostBasedPolicyProtocol.TCP
        ))
        self.assertTrue(host.add_host_based_policy(
            HostBasedPolicySrc.ANY, ["443"], HostBasedPolicyProtocol.UDP
        ))
        rules = host.host_based_policies
        self.assertEqual(
            [(rule.allow_proto, rule.allow_ports) for rule in rules],
            [
                (HostBasedPolicyProtocol.TCP, {"80", "443"}),
                (HostBasedPolicyProtocol.UDP, {"443"}),
            ],
        )
