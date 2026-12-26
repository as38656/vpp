#!/usr/bin/env python3

import re
import socket
import subprocess
import unittest
from ipaddress import ip_address, ip_interface

from scapy.layers.inet import IP, UDP, ICMP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrSegmentRouting, Raw
from scapy.layers.l2 import Ether, ARP, Dot3, GRE, LLC
from scapy.contrib.lacp import LACP
from scapy.contrib.lldp import (
    LLDPDUChassisID,
    LLDPDUPortID,
    LLDPDUTimeToLive,
    LLDPDUEndOfLLDPDU,
    LLDPDU,
)
from scapy.contrib.isis import ISIS_CommonHdr, ISIS_L1_LAN_Hello
from scapy.data import IP_PROTOS

from util import reassemble4
from host_interface import HostInterface
from vpp_object import VppObject
from framework import VppTestCase
from asfframework import (
    VppTestRunner,
    get_testcase_dirname,
)
from vpp_gre_interface import VppGreInterface
from vpp_ipip_tun_interface import VppIpIpTunInterface
from vpp_teib import VppTeib
from template_ipsec import (
    TemplateIpsec,
    IpsecTun4,
)
from template_ipsec import (
    TemplateIpsec,
    IpsecTun4,
)
from test_ipsec_tun_if_esp import TemplateIpsecItf4
from test_wireguard import VppWgInterface, VppWgPeer
from config import config
from vpp_ip_route import FibPathType
from vpp_neighbor import VppNeighbor, find_nbr
from vpp_papi import VppEnum
from vpp_qemu_utils import (
    add_namespace_route,
    delete_namespace_route,
    add_namespace_multipath_route,
    del_namespace_route,
    add_namespace_address,
    del_namespace_address,
    add_namespace_neighbor,
    del_namespace_neighbor,
    NextHop,
    create_namespace,
    delete_all_namespaces,
    set_interface_up,
    set_interface_down,
    get_interface_addresses,
    get_interface_info,
    interface_exists,
    is_interface_up,
    get_interface_mtu,
)


class VppLcpPair(VppObject):
    def __init__(self, test, phy, host):
        self._test = test
        self.phy = phy
        self.host = host

    def add_vpp_config(self):
        self._test.vapi.cli("test lcp add phy %s host %s" % (self.phy, self.host))
        self._test.registry.register(self, self._test.logger)
        return self

    def remove_vpp_config(self):
        self._test.vapi.cli("test lcp del phy %s host %s" % (self.phy, self.host))

    def object_id(self):
        return "lcp:%d:%d" % (self.phy.sw_if_index, self.host.sw_if_index)

    def query_vpp_config(self):
        pairs = list(self._test.vapi.vpp.details_iter(self._test.vapi.lcp_itf_pair_get))

        for p in pairs:
            if (
                p.phy_sw_if_index == self.phy.sw_if_index
                and p.host_sw_if_index == self.host.sw_if_index
            ):
                return True
        return False


@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCP(VppTestCase):
    """Linux Control Plane"""

    extra_vpp_plugin_config = [
        "plugin",
        "linux_cp_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "linux_cp_unittest_plugin.so",
        "{",
        "enable",
        "}",
    ]

    @classmethod
    def setUpClass(cls):
        super(TestLinuxCP, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestLinuxCP, cls).tearDownClass()

    def setUp(self):
        super(TestLinuxCP, self).setUp()

        # create 4 pg interfaces so we can create two pairs
        self.create_pg_interfaces(range(4))

        # create on ip4 and one ip6 pg tun
        self.pg_interfaces += self.create_pg_ip4_interfaces(range(4, 5))
        self.pg_interfaces += self.create_pg_ip6_interfaces(range(5, 6))

        for i in self.pg_interfaces:
            i.admin_up()

    def tearDown(self):
        for i in self.pg_interfaces:
            i.admin_down()
        super(TestLinuxCP, self).tearDown()

    def test_linux_cp_tap(self):
        """Linux CP TAP"""

        #
        # Setup
        #

        arp_opts = {"who-has": 1, "is-at": 2}

        # create two pairs, wihch a bunch of hots on the phys
        hosts = [self.pg0, self.pg1]
        phys = [self.pg2, self.pg3]
        N_HOSTS = 4

        for phy in phys:
            phy.config_ip4()
            phy.generate_remote_hosts(4)
            phy.configure_ipv4_neighbors()

        pair1 = VppLcpPair(self, phys[0], hosts[0]).add_vpp_config()
        pair2 = VppLcpPair(self, phys[1], hosts[1]).add_vpp_config()

        self.logger.info(self.vapi.cli("sh lcp adj verbose"))
        self.logger.info(self.vapi.cli("sh lcp"))

        #
        # Traffic Tests
        #

        # hosts to phys
        for phy, host in zip(phys, hosts):
            for j in range(N_HOSTS):
                p = (
                    Ether(src=phy.local_mac, dst=host.local_mac)
                    / IP(src=phy.local_ip4, dst=phy.remote_hosts[j].ip4)
                    / UDP(sport=1234, dport=1234)
                    / Raw()
                )

                rxs = self.send_and_expect(host, [p], phy)

                # verify packet is unchanged
                for rx in rxs:
                    self.assertEqual(p.show2(True), rx.show2(True))

                # ARPs x-connect to phy
                p = Ether(dst="ff:ff:ff:ff:ff:ff", src=phy.remote_hosts[j].mac) / ARP(
                    op="who-has",
                    hwdst=phy.remote_hosts[j].mac,
                    hwsrc=phy.local_mac,
                    psrc=phy.local_ip4,
                    pdst=phy.remote_hosts[j].ip4,
                )

                rxs = self.send_and_expect(host, [p], phy)

                # verify packet is unchanged
                for rx in rxs:
                    self.assertEqual(p.show2(True), rx.show2(True))

        # phy to host
        for phy, host in zip(phys, hosts):
            for j in range(N_HOSTS):
                p = (
                    Ether(dst=phy.local_mac, src=phy.remote_hosts[j].mac)
                    / IP(dst=phy.local_ip4, src=phy.remote_hosts[j].ip4)
                    / UDP(sport=1234, dport=1234)
                    / Raw()
                )

                rxs = self.send_and_expect(phy, [p], host)

                # verify packet is unchanged
                for rx in rxs:
                    self.assertEqual(p.show2(True), rx.show2(True))

                # ARPs rx'd on the phy are sent to the host
                p = Ether(dst="ff:ff:ff:ff:ff:ff", src=phy.remote_hosts[j].mac) / ARP(
                    op="is-at",
                    hwsrc=phy.remote_hosts[j].mac,
                    hwdst=phy.local_mac,
                    pdst=phy.local_ip4,
                    psrc=phy.remote_hosts[j].ip4,
                )

                rxs = self.send_and_expect(phy, [p], host)

                # verify packet is unchanged
                for rx in rxs:
                    self.assertEqual(p.show2(True), rx.show2(True))

        # cleanup
        for phy in phys:
            phy.unconfig_ip4()

    def test_linux_cp_sync_unnumbered(self):
        """Linux CP Sync Unnumbered"""

        # default should be enabled
        reply = self.vapi.lcp_sync_unnumbered_get()
        self.assertTrue(reply.is_enable)

        # disable it
        self.vapi.lcp_sync_unnumbered_set(is_enable=False)

        # verify it is now disabled
        reply = self.vapi.lcp_sync_unnumbered_get()
        self.assertFalse(reply.is_enable)

        # re-enable for clean state
        self.vapi.lcp_sync_unnumbered_set(is_enable=True)

    def test_linux_cp_tun(self):
        """Linux CP TUN"""

        #
        # Setup
        #
        N_PKTS = 31

        # create two pairs, wihch a bunch of hots on the phys
        hosts = [self.pg4, self.pg5]
        phy = self.pg2

        phy.config_ip4()
        phy.config_ip6()
        phy.resolve_arp()
        phy.resolve_ndp()

        tun4 = VppIpIpTunInterface(
            self, phy, phy.local_ip4, phy.remote_ip4
        ).add_vpp_config()
        tun6 = VppIpIpTunInterface(
            self, phy, phy.local_ip6, phy.remote_ip6
        ).add_vpp_config()
        tuns = [tun4, tun6]

        tun4.admin_up()
        tun4.config_ip4()
        tun6.admin_up()
        tun6.config_ip6()

        pair1 = VppLcpPair(self, tuns[0], hosts[0]).add_vpp_config()
        pair2 = VppLcpPair(self, tuns[1], hosts[1]).add_vpp_config()

        self.logger.info(self.vapi.cli("sh lcp adj verbose"))
        self.logger.info(self.vapi.cli("sh lcp"))
        self.logger.info(self.vapi.cli("sh ip punt redirect"))

        #
        # Traffic Tests
        #

        # host to phy for v4
        p = IP(src=tun4.local_ip4, dst="2.2.2.2") / UDP(sport=1234, dport=1234) / Raw()

        rxs = self.send_and_expect(self.pg4, p * N_PKTS, phy)

        # verify inner packet is unchanged and has the tunnel encap
        for rx in rxs:
            self.assertEqual(rx[Ether].dst, phy.remote_mac)
            self.assertEqual(rx[IP].dst, phy.remote_ip4)
            self.assertEqual(rx[IP].src, phy.local_ip4)
            inner = IP(bytes(rx[IP].payload))
            self.assertEqual(inner.src, tun4.local_ip4)
            self.assertEqual(inner.dst, "2.2.2.2")

        # host to phy for v6
        p = IPv6(src=tun6.local_ip6, dst="2::2") / UDP(sport=1234, dport=1234) / Raw()

        rxs = self.send_and_expect(self.pg5, p * N_PKTS, phy)

        # verify inner packet is unchanged and has the tunnel encap
        for rx in rxs:
            self.assertEqual(rx[IPv6].dst, phy.remote_ip6)
            self.assertEqual(rx[IPv6].src, phy.local_ip6)
            inner = IPv6(bytes(rx[IPv6].payload))
            self.assertEqual(inner.src, tun6.local_ip6)
            self.assertEqual(inner.dst, "2::2")

        # phy to host v4
        p = (
            Ether(dst=phy.local_mac, src=phy.remote_mac)
            / IP(dst=phy.local_ip4, src=phy.remote_ip4)
            / IP(dst=tun4.local_ip4, src=tun4.remote_ip4)
            / UDP(sport=1234, dport=1234)
            / Raw()
        )

        rxs = self.send_and_expect(phy, p * N_PKTS, self.pg4)
        for rx in rxs:
            rx = IP(bytes(rx))
            self.assertEqual(rx[IP].dst, tun4.local_ip4)
            self.assertEqual(rx[IP].src, tun4.remote_ip4)

        # phy to host v6
        p = (
            Ether(dst=phy.local_mac, src=phy.remote_mac)
            / IPv6(dst=phy.local_ip6, src=phy.remote_ip6)
            / IPv6(dst=tun6.local_ip6, src=tun6.remote_ip6)
            / UDP(sport=1234, dport=1234)
            / Raw()
        )

        rxs = self.send_and_expect(phy, p * N_PKTS, self.pg5)
        for rx in rxs:
            rx = IPv6(bytes(rx))
            self.assertEqual(rx[IPv6].dst, tun6.local_ip6)
            self.assertEqual(rx[IPv6].src, tun6.remote_ip6)

        # cleanup
        phy.unconfig_ip4()
        phy.unconfig_ip6()

        tun4.unconfig_ip4()
        tun6.unconfig_ip6()


@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCPIpsec(TemplateIpsec, TemplateIpsecItf4, IpsecTun4):
    """IPsec Interface IPv4"""

    extra_vpp_plugin_config = [
        "plugin",
        "linux_cp_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "linux_cp_unittest_plugin.so",
        "{",
        "enable",
        "}",
    ]

    def setUp(self):
        super(TestLinuxCPIpsec, self).setUp()

        self.tun_if = self.pg0
        self.pg_interfaces += self.create_pg_ip4_interfaces(range(3, 4))
        self.pg_interfaces += self.create_pg_ip6_interfaces(range(4, 5))

    def tearDown(self):
        super(TestLinuxCPIpsec, self).tearDown()

    def verify_encrypted(self, p, sa, rxs):
        decrypt_pkts = []
        for rx in rxs:
            if p.nat_header:
                self.assertEqual(rx[UDP].dport, 4500)
            self.assert_packet_checksums_valid(rx)
            self.assertEqual(len(rx) - len(Ether()), rx[IP].len)
            try:
                rx_ip = rx[IP]
                decrypt_pkt = p.vpp_tun_sa.decrypt(rx_ip)
                if not decrypt_pkt.haslayer(IP):
                    decrypt_pkt = IP(decrypt_pkt[Raw].load)
                if rx_ip.proto == socket.IPPROTO_ESP:
                    self.verify_esp_padding(sa, rx_ip[ESP].data, decrypt_pkt)
                decrypt_pkts.append(decrypt_pkt)
                self.assert_equal(decrypt_pkt.src, p.tun_if.local_ip4)
                self.assert_equal(decrypt_pkt.dst, p.tun_if.remote_ip4)
            except:
                self.logger.debug(ppp("Unexpected packet:", rx))
                try:
                    self.logger.debug(ppp("Decrypted packet:", decrypt_pkt))
                except:
                    pass
                raise
        pkts = reassemble4(decrypt_pkts)
        for pkt in pkts:
            self.assert_packet_checksums_valid(pkt)

    def verify_decrypted(self, p, rxs):
        for rx in rxs:
            rx = IP(bytes(rx))
            self.assert_equal(rx[IP].src, p.tun_if.remote_ip4)
            self.assert_equal(rx[IP].dst, p.tun_if.local_ip4)
            self.assert_packet_checksums_valid(rx)

    def gen_encrypt_pkts(self, p, sa, sw_intf, src, dst, count=1, payload_size=54):
        return [
            Ether(src=sw_intf.remote_mac, dst=sw_intf.local_mac)
            / sa.encrypt(
                IP(src=src, dst=dst)
                / UDP(sport=1111, dport=2222)
                / Raw(b"X" * payload_size)
            )
            for i in range(count)
        ]

    def test_linux_cp_ipsec4_tun(self):
        """Linux CP Ipsec TUN"""

        #
        # Setup
        #
        N_PKTS = 31

        # the pg that paris with the tunnel
        self.host = self.pg3

        # tunnel and protection setup
        p = self.ipv4_params

        self.config_network(p)
        self.config_sa_tun(p, self.pg0.local_ip4, self.pg0.remote_ip4)
        self.config_protect(p)

        pair = VppLcpPair(self, p.tun_if, self.host).add_vpp_config()

        self.logger.info(self.vapi.cli("sh int addr"))
        self.logger.info(self.vapi.cli("sh lcp"))
        self.logger.info(self.vapi.cli("sh ip punt redirect"))

        #
        # Traffic Tests
        #

        # host to phy for v4
        pkt = (
            IP(src=p.tun_if.local_ip4, dst=p.tun_if.remote_ip4)
            / UDP(sport=1234, dport=1234)
            / Raw()
        )

        rxs = self.send_and_expect(self.host, pkt * N_PKTS, self.tun_if)
        self.verify_encrypted(p, p.vpp_tun_sa, rxs)

        # phy to host for v4
        pkts = self.gen_encrypt_pkts(
            p,
            p.scapy_tun_sa,
            self.tun_if,
            src=p.tun_if.remote_ip4,
            dst=p.tun_if.local_ip4,
            count=N_PKTS,
        )
        rxs = self.send_and_expect(self.tun_if, pkts, self.host)
        self.verify_decrypted(p, rxs)

        # cleanup
        pair.remove_vpp_config()
        self.unconfig_protect(p)
        self.unconfig_sa(p)
        self.unconfig_network(p)


@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCPEthertype(VppTestCase):
    """Linux CP Ethertype"""

    extra_vpp_plugin_config = [
        "plugin",
        "linux_cp_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "linux_cp_unittest_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "lldp_plugin.so",
        "{",
        "disable",
        "}",
    ]

    LACP_ETHERTYPE = 0x8809
    LLDP_ETHERTYPE = 0x88CC

    @classmethod
    def setUpClass(cls):
        super(TestLinuxCPEthertype, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestLinuxCPEthertype, cls).tearDownClass()

    def setUp(self):
        super(TestLinuxCPEthertype, self).setUp()
        self.create_pg_interfaces(range(2))
        for i in self.pg_interfaces:
            i.admin_up()

        self.host = self.pg0
        self.phy = self.pg1

        self.pair = VppLcpPair(self, self.phy, self.host).add_vpp_config()
        self.logger.info(self.vapi.cli("sh lcp"))

    def tearDown(self):
        self.pair.remove_vpp_config()

        for i in self.pg_interfaces:
            i.admin_down()
        super(TestLinuxCPEthertype, self).tearDown()

    def send_packet(self, sender, receiver, ethertype, dst, data, expect_copy=True):
        packet = Ether(src=sender.remote_mac, dst=dst, type=ethertype) / data
        if expect_copy:
            rxs = self.send_and_expect(sender, [packet], receiver)
            for rx in rxs:
                self.assertEqual(packet.show2(True), rx.show2(True))
        else:
            self.send_and_assert_no_replies(sender, [packet])

    def send_lacp_packet(self, sender, receiver, expect_copy=True):
        data = LACP(
            actor_system="00:00:00:00:00:01", partner_system="00:00:00:00:00:02"
        )
        self.send_packet(
            sender,
            receiver,
            self.LACP_ETHERTYPE,
            "01:80:c2:00:00:02",
            data,
            expect_copy,
        )

    def send_lldp_packet(self, sender, receiver, expect_copy=True):
        data = (
            LLDPDUChassisID(subtype=4, id="01:02:03:04:05:06")
            / LLDPDUPortID(subtype=3, id="07:08:09:0a:0b:0c")
            / LLDPDUTimeToLive(ttl=120)
            / LLDPDUEndOfLLDPDU()
        )
        self.send_packet(
            sender,
            receiver,
            self.LLDP_ETHERTYPE,
            "01:80:c2:00:00:0e",
            data,
            expect_copy,
        )

    def check_ethertype_enabled(self, ethertype, enabled=True):
        reply = self.vapi.lcp_ethertype_get()
        output = self.vapi.cli("show lcp ethertype")

        if enabled:
            self.assertIn(ethertype, reply.ethertypes)
            self.assertIn(hex(ethertype), output)
        else:
            self.assertNotIn(ethertype, reply.ethertypes)
            self.assertNotIn(hex(ethertype), output)

    def test_linux_cp_lacp(self):
        """Linux CP LACP Test"""
        self.check_ethertype_enabled(self.LACP_ETHERTYPE, enabled=False)
        self.send_lacp_packet(self.phy, self.host, expect_copy=False)
        self.send_lacp_packet(self.host, self.phy, expect_copy=False)

        self.vapi.cli("lcp ethertype enable " + str(self.LACP_ETHERTYPE))

        self.check_ethertype_enabled(self.LACP_ETHERTYPE, enabled=True)
        self.send_lacp_packet(self.phy, self.host, expect_copy=True)
        self.send_lacp_packet(self.host, self.phy, expect_copy=True)

    def test_linux_cp_lldp(self):
        """Linux CP LLDP Test"""
        self.check_ethertype_enabled(self.LLDP_ETHERTYPE, enabled=False)
        self.send_lldp_packet(self.phy, self.host, expect_copy=False)
        self.send_lldp_packet(self.host, self.phy, expect_copy=False)

        self.vapi.cli("lcp ethertype enable " + str(self.LLDP_ETHERTYPE))

        self.check_ethertype_enabled(self.LLDP_ETHERTYPE, enabled=True)
        self.send_lldp_packet(self.phy, self.host, expect_copy=True)
        self.send_lldp_packet(self.host, self.phy, expect_copy=True)


CLIB_U32_MAX = 4294967295


class TestLinuxCPNetNSBase(VppTestCase):
    """Base class for LCP tests that use real Linux namespaces."""

    extra_vpp_plugin_config = [
        "plugin",
        "linux_cp_plugin.so",
        "{",
        "enable",
        "}",
        "plugin",
        "linux_nl_plugin.so",
        "{",
        "enable",
        "}",
    ]

    @classmethod
    def setUpNetNS(cls):
        # The namespace must be set up before VPP starts
        cls.ns_history_name = (
            f"{config.tmp_dir}/{get_testcase_dirname(cls.__name__)}/history_ns.txt"
        )
        delete_all_namespaces(cls.ns_history_name)

        cls.ns_name = create_namespace(cls.ns_history_name)
        cls.vpp_cmdline.extend(
            [
                "linux-cp",
                "{",
                "default",
                "netns",
                cls.ns_name,
                "lcp-sync",
                "}",
            ]
        )

    @classmethod
    def attach_vpp(cls):
        cls.setUpNetNS()
        super().attach_vpp()

    @classmethod
    def run_vpp(cls):
        cls.setUpNetNS()
        super().run_vpp()

    @classmethod
    def tearDownClass(cls):
        delete_all_namespaces(cls.ns_history_name)
        super().tearDownClass()

    def poll_for(self, description, fn, expected, timeout=2.0, interval=0.1):
        """Poll fn() until it returns expected, or fail after timeout."""
        iterations = int(timeout / interval)
        actual = None
        for i in range(iterations):
            actual = fn()
            if actual == expected:
                return
            self.sleep(interval)
        self.assertEqual(actual, expected, description)

    def wait_sync(self, command):
        """Run a command that starts a synchronization and wait until it ends."""
        self.vapi.cli("clear logging")
        self.vapi.cli(command)
        self.poll_for(
            "synchronization with the kernel",
            lambda: "End synchronization of SRv6 routes"
            in self.vapi.cli("show logging"),
            True,
            timeout=10,
        )

    def resync(self):
        """Resynchronize linux-nl with the kernel and wait until it ends."""
        self.wait_sync("lcp nl resync")

    def route_lookup(self, prefix, exact=False):
        return self.vapi.api(
            self.vapi.papi.ip_route_lookup_v2,
            {
                "table_id": 0,
                "exact": exact,
                "prefix": prefix,
            },
        )

    def wait_route_source(self, prefix, src, present=True):
        # linux-cp applies kernel route changes asynchronously
        for i in range(0, 20):
            if (self.route_lookup(prefix, exact=True).route.src == src) == present:
                return
            self.sleep(0.1)
        self.fail(f"source {src} {'not ' if present else ''}on {prefix}")

    def get_paths(self, prefix):
        result = []
        route = self.route_lookup(prefix).route
        for path in route.paths:
            d = dict(type=path.type)
            if path.sw_if_index != CLIB_U32_MAX:
                d["sw_if_index"] = path.sw_if_index
            if str(path.nh.address.ip4) != "0.0.0.0":
                d["ip4"] = str(path.nh.address.ip4)
            result.append(d)
        return result

    def verify_paths(self, prefix, *expected_paths):
        for i in range(0, 20):
            paths = self.get_paths(prefix)
            if paths == list(expected_paths):
                break
            self.sleep(0.1)
        else:
            self.assertEqual(paths, expected_paths)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPRoutes(TestLinuxCPNetNSBase):
    """Linux CP Routes"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_loopback_interfaces(2)

        cls.vapi.cli(f"lcp create loop0 host-if hloop0 netns {cls.ns_name}")
        cls.vapi.cli(f"lcp create loop1 host-if hloop1 netns {cls.ns_name}")

        cls.vapi.cli("set int ip address loop0 10.10.1.2/24")
        cls.vapi.cli("set int ip address loop1 10.20.1.2/24")

        for lo in cls.lo_interfaces:
            lo.admin_up()

    def test_linux_cp_route(self):
        """Linux CP Route"""
        add_namespace_route(self.ns_name, "default", dev="hloop0", gw_ip="10.10.1.1")
        add_namespace_route(
            self.ns_name, "192.168.100.0/24", dev="hloop1", gw_ip="10.20.1.1"
        )

        self.verify_paths(
            "192.168.1.1/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[0].sw_if_index,
                ip4="10.10.1.1",
            ),
        )
        self.verify_paths(
            "192.168.100.1/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[1].sw_if_index,
                ip4="10.20.1.1",
            ),
        )

        set_interface_down(self.ns_name, "hloop0")

        self.verify_paths("192.168.1.1/32", dict(type=FibPathType.FIB_PATH_TYPE_DROP))
        self.verify_paths(
            "192.168.100.1/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[1].sw_if_index,
                ip4="10.20.1.1",
            ),
        )

        set_interface_down(self.ns_name, "hloop1")

        self.verify_paths("192.168.1.1/32", dict(type=FibPathType.FIB_PATH_TYPE_DROP))
        self.verify_paths("192.168.100.1/32", dict(type=FibPathType.FIB_PATH_TYPE_DROP))

        set_interface_up(self.ns_name, "hloop0")
        set_interface_up(self.ns_name, "hloop1")

    def test_linux_cp_multipath_route(self):
        """Linux CP Multipath Route"""
        add_namespace_multipath_route(
            self.ns_name,
            "default",
            NextHop(gw_ip="10.10.1.1", dev="hloop0"),
            NextHop(gw_ip="10.20.1.1", dev="hloop1"),
        )
        self.verify_paths(
            "192.168.1.1/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[0].sw_if_index,
                ip4="10.10.1.1",
            ),
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[1].sw_if_index,
                ip4="10.20.1.1",
            ),
        )
        set_interface_down(self.ns_name, "hloop0")
        self.verify_paths(
            "192.168.1.1/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[1].sw_if_index,
                ip4="10.20.1.1",
            ),
        )
        set_interface_down(self.ns_name, "hloop1")
        self.verify_paths("192.168.1.1/32", dict(type=FibPathType.FIB_PATH_TYPE_DROP))
        set_interface_up(self.ns_name, "hloop0")
        set_interface_up(self.ns_name, "hloop1")

    def test_linux_cp_route_on_adj_fib(self):
        """Linux CP Route On An Existing Adj-Fib Entry"""
        # the neighbour creates the /32 adj-fib entry first, so the kernel
        # route joins an existing entry as a new source. Its path must be
        # the only one, with no drop next to it
        lcp_rt = [
            s.src.id for s in self.vapi.fib_source_dump() if s.src.name == "lcp-rt"
        ][0]
        add_namespace_neighbor(
            self.ns_name, "hloop0", "10.10.1.44", "de:ad:be:ef:00:01"
        )
        self.addCleanup(del_namespace_neighbor, self.ns_name, "hloop0", "10.10.1.44")
        for _ in range(50):
            if find_nbr(
                self, self.lo_interfaces[0].sw_if_index, "10.10.1.44", is_static=1
            ):
                break
            self.sleep(0.1)
        else:
            self.fail("the neighbor of Linux is not in VPP")
        self.verify_paths(
            "10.10.1.44/32",
            dict(
                type=FibPathType.FIB_PATH_TYPE_NORMAL,
                sw_if_index=self.lo_interfaces[0].sw_if_index,
                ip4="10.10.1.44",
            ),
        )

        add_namespace_route(self.ns_name, "10.10.1.44/32", dev="hloop0")
        try:
            self.wait_route_source("10.10.1.44/32", lcp_rt)
            self.logger.info(self.vapi.cli("show ip fib 10.10.1.44/32"))
            self.assertEqual(
                self.get_paths("10.10.1.44/32"),
                [
                    dict(
                        type=FibPathType.FIB_PATH_TYPE_NORMAL,
                        sw_if_index=self.lo_interfaces[0].sw_if_index,
                        ip4="10.10.1.44",
                    )
                ],
            )
        finally:
            # best effort, so that a failure above is the one reported
            delete_namespace_route(
                self.ns_name, "10.10.1.44/32", dev="hloop0", check=False
            )
        # leave the adj-fib alone on the entry before the neighbour goes
        self.wait_route_source("10.10.1.44/32", lcp_rt, present=False)


ISIS_PROTO = 0x83


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPTunnelNeighbors(TestLinuxCPNetNSBase):
    """Linux CP neighbors of tunnels"""

    tun = "htun"
    peers = (("10.50.0.2", "2001:db8:50::2"), ("10.50.0.3", "2001:db8:50::3"))

    def setUp(self):
        super().setUp()
        self.ns_run(
            "sh",
            "-c",
            "echo 0 > /proc/sys/net/ipv6/conf/default/router_solicitations",
        )
        self.create_pg_interfaces(range(2))
        for i in self.pg_interfaces:
            i.admin_up()
            i.config_ip4()
            i.config_ip6()
            i.resolve_arp()
            i.resolve_ndp()
        self.pg0.generate_remote_hosts(2)
        self.pg0.configure_ipv4_neighbors()
        self.routes = []
        self.teardown_cli = []

    def tearDown(self):
        for prefix in self.routes:
            family = "-6" if ":" in prefix else "-4"
            self.ns_ip(family, "route", "del", prefix)
            self.poll_for(f"{prefix} not in VPP", lambda: self.in_vpp(prefix), False)
        for cmd in reversed(self.teardown_cli):
            self.vapi.cli(cmd)
        for i in self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.admin_down()
        super().tearDown()

    def ns_run(self, *args):
        cmd = ["ip", "netns", "exec", self.ns_name, *args]
        return subprocess.run(cmd, capture_output=True, check=True, text=True).stdout

    def ns_ip(self, *args):
        return self.ns_run("ip", *args)

    def in_vpp(self, prefix):
        table = "ip6" if ":" in prefix else "ip"
        return "lcp-rt refs:" in self.vapi.cli(f"show {table} fib {prefix}")

    def add_route(self, prefix, peer):
        self.ns_ip("route", "add", prefix, "via", peer)
        self.routes.append(prefix)
        self.poll_for(f"{prefix} in VPP", lambda: self.in_vpp(prefix), True)

    def add_pair(self, tunnel, n_peers):
        tunnel.admin_up()
        self.wait_sync(
            f"lcp create {tunnel.name} host-if {self.tun} netns {self.ns_name} tun"
        )
        self.teardown_cli.append(f"lcp delete {tunnel.name}")
        for address in ("10.50.0.1/24", "2001:db8:50::1/64"):
            self.vapi.cli(f"set interface ip address {tunnel.name} {address}")
            self.teardown_cli.append(
                f"set interface ip address del {tunnel.name} {address}"
            )
        self.poll_for(
            "addresses in Linux",
            lambda: "2001:db8:50::1/64" in self.ns_ip("addr", "show", "dev", self.tun),
            True,
        )
        for i, (peer4, peer6) in enumerate(self.peers[:n_peers]):
            self.add_route(f"10.60.{i}.0/24", peer4)
            self.add_route(f"2001:db8:60:{i + 1}::/64", peer6)

    def linux_neighbors(self):
        out = self.ns_ip("neigh", "show", "nud", "noarp", "dev", self.tun)
        return {line.split()[0] for line in out.splitlines()}

    def vpp_neighbors(self, tunnel):
        return [
            str(n.neighbor.ip_address)
            for af in (socket.AF_INET, socket.AF_INET6)
            for n in self.vapi.ip_neighbor_dump(
                sw_if_index=tunnel.sw_if_index, af=int(af == socket.AF_INET6)
            )
        ]

    def ping(self, ip):
        subprocess.run(
            ["ip", "netns", "exec", self.ns_name, "ping", "-c1", "-W0.1", ip],
            capture_output=True,
        )

    def verify_forwarded(self, verify_outer, i, L3, dst):
        src = self.pg1.remote_ip6 if L3 is IPv6 else self.pg1.remote_ip4
        p = (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / L3(src=src, dst=dst)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xa5" * 64)
        )
        for rx in self.send_and_expect(self.pg1, [p] * 3, self.pg0):
            inner = verify_outer(rx, i)
            self.assertEqual(inner[L3].src, src)
            self.assertEqual(inner[L3].dst, dst)

    def verify_from_linux(self, verify_outer, L3, dst):
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        self.ping(dst)
        rx = self.pg0.get_capture(1, timeout=1)[0]
        self.assertEqual(verify_outer(rx, 0)[L3].dst, dst)

    def verify_traffic(self, verify_outer, n_peers, p2p):
        for i, (peer4, peer6) in enumerate(self.peers[:n_peers]):
            for L3, peer, routed in (
                (IP, peer4, f"10.60.{i}.5"),
                (IPv6, peer6, f"2001:db8:60:{i + 1}::5"),
            ):
                with self.subTest(af=L3.__name__, to="routed", peer=i):
                    self.verify_forwarded(verify_outer, i, L3, routed)
                if not p2p:
                    continue
                with self.subTest(af=L3.__name__, to="connected"):
                    self.verify_forwarded(verify_outer, i, L3, peer)
                with self.subTest(af=L3.__name__, to="from Linux"):
                    self.verify_from_linux(verify_outer, L3, peer)

    def _test_resync(self, tunnel, verify_outer, n_peers=1, p2p=True):
        self.verify_traffic(verify_outer, n_peers, p2p)

        peers = self.peers[:n_peers]
        for ip in [ip for pair in peers for ip in pair]:
            self.ping(ip)
        neighbors = {"0.0.0.0"} | {peer6 for _, peer6 in peers}
        self.assertLessEqual(neighbors, self.linux_neighbors())

        self.resync()
        with self.subTest("neighbors after a resync"):
            self.assertEqual([], self.vpp_neighbors(tunnel))
        self.verify_traffic(verify_outer, n_peers, p2p)

        for ip in neighbors:
            self.ns_ip("neigh", "del", ip, "dev", self.tun)
        self.sleep(0.5)
        with self.subTest("neighbors deleted from Linux"):
            self.verify_traffic(verify_outer, n_peers, p2p)

    def test_gre(self):
        """A resync keeps the adjacencies of a GRE tunnel"""
        tunnel = VppGreInterface(
            self, self.pg0.local_ip4, self.pg0.remote_ip4
        ).add_vpp_config()
        self.add_pair(tunnel, 1)

        def verify_outer(rx, _):
            self.assertEqual(rx[IP].dst, self.pg0.remote_ip4)
            return rx[GRE].payload

        self._test_resync(tunnel, verify_outer)

    def test_gre_over_ip6(self):
        """A resync keeps the adjacencies of a GRE tunnel over IPv6"""
        tunnel = VppGreInterface(
            self, self.pg0.local_ip6, self.pg0.remote_ip6
        ).add_vpp_config()
        self.add_pair(tunnel, 1)

        def verify_outer(rx, _):
            self.assertEqual(rx[IPv6].dst, self.pg0.remote_ip6)
            return rx[GRE].payload

        self._test_resync(tunnel, verify_outer)

    def test_mgre(self):
        """A resync keeps the adjacencies of a multipoint GRE tunnel"""
        tunnel = VppGreInterface(
            self,
            self.pg0.local_ip4,
            "0.0.0.0",
            mode=VppEnum.vl_api_tunnel_mode_t.TUNNEL_API_MODE_MP,
        ).add_vpp_config()
        for host, peers in zip(self.pg0.remote_hosts, self.peers):
            for ip in peers:
                VppTeib(self, tunnel, ip, host.ip4).add_vpp_config()
        self.add_pair(tunnel, 2)

        def verify_outer(rx, i):
            self.assertEqual(rx[IP].dst, self.pg0.remote_hosts[i].ip4)
            return rx[GRE].payload

        self._test_resync(tunnel, verify_outer, n_peers=2, p2p=False)

    def test_ipip(self):
        """A resync keeps the adjacencies of an IPIP tunnel"""
        tunnel = VppIpIpTunInterface(
            self, self.pg0, self.pg0.local_ip4, self.pg0.remote_ip4
        ).add_vpp_config()
        self.add_pair(tunnel, 1)

        def verify_outer(rx, _):
            self.assertEqual(rx[IP].dst, self.pg0.remote_ip4)
            return rx[IP].payload

        self._test_resync(tunnel, verify_outer)

    def test_vpp_neighbor(self):
        """A resync keeps the neighbor that VPP has on a tunnel"""
        tunnel = VppIpIpTunInterface(
            self, self.pg0, self.pg0.local_ip4, self.pg0.remote_ip4
        ).add_vpp_config()
        self.add_pair(tunnel, 1)
        neighbor = VppNeighbor(
            self,
            tunnel.sw_if_index,
            "02:00:00:00:00:01",
            "2001:db8:50::9",
            is_static=True,
        ).add_vpp_config()
        self.resync()
        self.assertTrue(neighbor.query_vpp_config())

    @unittest.skipIf(
        "wireguard" in config.excluded_plugins, "Exclude Wireguard plugin tests"
    )
    def test_wireguard(self):
        """A resync keeps the adjacencies of a Wireguard tunnel"""
        tunnel = VppWgInterface(self, self.pg0.local_ip4, 12323).add_vpp_config()
        self.add_pair(tunnel, 1)
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        peer = VppWgPeer(
            self,
            tunnel,
            self.pg0.remote_ip4,
            12324,
            ["10.50.0.0/24", "10.60.0.0/16", "2001:db8:50::/64", "2001:db8:60::/48"],
        ).add_vpp_config()
        init = self.pg0.get_capture(1, timeout=2)[0]
        response = peer.consume_init(init, self.pg0)
        keepalive = self.send_and_expect(self.pg0, [response], self.pg0)[0]
        self.assertEqual(0, len(peer.decrypt_transport(keepalive)))

        def verify_outer(rx, _):
            inner = peer.decrypt_transport(rx)
            return (IPv6 if inner[0] >> 4 == 6 else IP)(inner)

        self._test_resync(tunnel, verify_outer, p2p=False)


@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCPOSI(VppTestCase):
    """Linux CP OSI registration and passthrough"""

    extra_vpp_plugin_config = [
        "plugin linux_cp_plugin.so { enable }",
        "plugin linux_cp_unittest_plugin.so { enable }",
    ]

    @classmethod
    def setUpClass(cls):
        super(TestLinuxCPOSI, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestLinuxCPOSI, cls).tearDownClass()

    def tearDown(self):
        self.pair.remove_vpp_config()

        for i in self.pg_interfaces:
            i.admin_down()
        super(TestLinuxCPOSI, self).tearDown()

    def setUp(self):
        super(TestLinuxCPOSI, self).setUp()
        self.create_pg_interfaces(range(2))
        for i in self.pg_interfaces:
            i.admin_up()

        self.host = self.pg0
        self.phy = self.pg1

        self.pair = VppLcpPair(self, self.phy, self.host).add_vpp_config()
        self.logger.info(self.vapi.cli("sh lcp"))

    def num_osi_protos_enabled(self):
        reply = self.vapi.lcp_osi_proto_get()
        return reply.count

    def osi_proto_is_enabled(self, proto, expected=True):
        reply = self.vapi.lcp_osi_proto_get()
        self.assertEqual(expected, (proto in reply.osi_protos))
        return reply.count

    def test_linux_cp_osi_registration(self):
        """Linux CP OSI proto registration"""

        VNET_API_ERROR_INVALID_REGISTRATION = -31
        CLNP_PROTO = 0x81
        BAD_OSI_PROTO = 0xFF

        # verify that CLNP is not registered
        count_before = self.osi_proto_is_enabled(CLNP_PROTO, expected=False)

        # register CLNP, verify that it was enabled
        self.vapi.lcp_osi_proto_enable(osi_proto=CLNP_PROTO)
        count_after = self.osi_proto_is_enabled(CLNP_PROTO, expected=True)
        self.assertEqual(count_after, count_before + 1)
        count_before = count_after

        # register an unknown proto, verify that its not enabled
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.lcp_osi_proto_enable(osi_proto=BAD_OSI_PROTO)
        self.assertEqual(reply.retval, VNET_API_ERROR_INVALID_REGISTRATION)
        count_after = self.osi_proto_is_enabled(BAD_OSI_PROTO, expected=False)
        self.assertEqual(count_before, count_after)

    def send_isis_packets(self, sender, receiver, expect_copy=True):
        # Two cases:
        # - Original ethernet framing (size instead of ethertype)
        # - Ethernet II framing (ethertype containing LLC-Encap ethertype)
        ISIS_ALL_L1 = "01:80:c2:00:00:14"
        LLC_ETHERTYPE = 0x8870
        no_encap = (
            Dot3(src=sender.remote_mac, dst=ISIS_ALL_L1)
            / LLC()
            / ISIS_CommonHdr()
            / ISIS_L1_LAN_Hello(circuittype="L1")
        )
        encap = (
            Ether(src=sender.remote_mac, dst=ISIS_ALL_L1, type=LLC_ETHERTYPE)
            / LLC()
            / ISIS_CommonHdr()
            / ISIS_L1_LAN_Hello(circuittype="L1")
        )
        packets = [no_encap, encap]

        if expect_copy:
            rxs = self.send_and_expect(sender, packets, receiver)
            for rx in rxs:
                if Ether in rx:
                    self.assertEqual(encap.show2(True), rx.show2(True))
                else:
                    self.assertEqual(no_encap.show2(True), rx.show2(True))
        else:
            self.send_and_assert_no_replies(sender, packets)

    def test_linux_cp_osi_passthrough(self):
        """Linux CP OSI proto passthrough"""

        # IS-IS should not be registered yet
        count_before = self.osi_proto_is_enabled(ISIS_PROTO, expected=False)

        # send IS-IS packets in both directions, they should not be forwarded
        self.send_isis_packets(self.phy, self.host, expect_copy=False)
        self.send_isis_packets(self.host, self.phy, expect_copy=False)

        # register IS-IS, verify success
        reply = self.vapi.lcp_osi_proto_enable(osi_proto=ISIS_PROTO)
        count_after = self.osi_proto_is_enabled(ISIS_PROTO, expected=True)
        self.assertEqual(count_after, count_before + 1)

        # re-send IS-IS packets, they should be forwarded now
        self.send_isis_packets(self.phy, self.host, expect_copy=True)
        self.send_isis_packets(self.host, self.phy, expect_copy=True)


@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCPOSINotLoaded(VppTestCase):
    """Linux CP OSI registration without osi_plugin"""

    extra_vpp_plugin_config = [
        "plugin linux_cp_plugin.so { enable }",
        "plugin osi_plugin.so { disable }",
    ]

    VNET_API_ERROR_FEATURE_DISABLED = -30

    @classmethod
    def setUpClass(cls):
        super(TestLinuxCPOSINotLoaded, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestLinuxCPOSINotLoaded, cls).tearDownClass()

    def setUp(self):
        super(TestLinuxCPOSINotLoaded, self).setUp()

    def tearDown(self):
        super(TestLinuxCPOSINotLoaded, self).tearDown()

    def test_linux_cp_osi_not_loaded(self):
        """Linux CP OSI proto registration without osi_plugin"""

        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.lcp_osi_proto_enable(osi_proto=ISIS_PROTO)

        self.assertEqual(reply.retval, self.VNET_API_ERROR_FEATURE_DISABLED)


def _prefix_tuple(prefix):
    """Split a prefix string like "10.10.1.2/24" into ("10.10.1.2", 24)."""
    iface = ip_interface(prefix)
    return (str(iface.ip), iface.network.prefixlen)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPSync(TestLinuxCPNetNSBase):
    """Linux CP VPP-to-Linux State Sync"""

    # Addresses assigned to loop0 in the IPv4/IPv6 address sync tests.
    loop0_prefixes_v4 = ["10.10.1.2/24", "10.10.2.2/24"]
    loop0_prefixes_v6 = ["2001:db8:1::2/64", "2001:db8:2::2/64"]
    # State applied to loop0 in the lcp-sync toggle test.
    loop0_toggle_prefix_v4 = "10.30.1.2/24"
    loop0_toggle_mtu = 3000

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_loopback_interfaces(2)
        cls.vapi.cli(f"lcp create loop0 host-if hloop0 netns {cls.ns_name}")
        cls.vapi.cli(f"lcp create loop1 host-if hloop1 netns {cls.ns_name}")

    def _get_ipv6_global_addresses(self, ifname):
        """Get non-link-local IPv6 addresses."""
        addrs = get_interface_addresses(self.ns_name, ifname, family="inet6")
        return sorted(
            [(addr, plen) for addr, plen in addrs if not addr.startswith("fe80:")]
        )

    def _add_addr(self, sw_if_index, prefix):
        self.vapi.sw_interface_add_del_address(sw_if_index=sw_if_index, prefix=prefix)

    def _del_addr(self, sw_if_index, prefix):
        self.vapi.sw_interface_add_del_address(
            sw_if_index=sw_if_index, prefix=prefix, is_add=0
        )

    def test_lcp_sync_admin_state(self):
        """VPP admin state changes sync to Linux"""
        # Loopbacks default to admin-down, so the host side should already
        # be down without waiting.
        self.assertFalse(is_interface_up(self.ns_name, "hloop0"))
        self.assertFalse(is_interface_up(self.ns_name, "hloop1"))

        # Bring loop0 up in VPP, verify Linux side
        self.lo_interfaces[0].admin_up()
        self.poll_for(
            "hloop0 up after VPP admin_up",
            lambda: is_interface_up(self.ns_name, "hloop0"),
            True,
        )
        self.assertFalse(is_interface_up(self.ns_name, "hloop1"))

        # Bring loop0 down in VPP, verify Linux side
        self.lo_interfaces[0].admin_down()
        self.poll_for(
            "hloop0 down after VPP admin_down",
            lambda: is_interface_up(self.ns_name, "hloop0"),
            False,
        )

        # Bring both up
        for lo in self.lo_interfaces:
            lo.admin_up()
        self.poll_for(
            "hloop0 up", lambda: is_interface_up(self.ns_name, "hloop0"), True
        )
        self.poll_for(
            "hloop1 up", lambda: is_interface_up(self.ns_name, "hloop1"), True
        )

        # Bring both down (cleanup)
        for lo in self.lo_interfaces:
            lo.admin_down()
        self.poll_for(
            "hloop0 down", lambda: is_interface_up(self.ns_name, "hloop0"), False
        )
        self.poll_for(
            "hloop1 down", lambda: is_interface_up(self.ns_name, "hloop1"), False
        )

    def test_lcp_sync_mtu(self):
        """VPP MTU changes sync to Linux"""
        loop0 = self.lo_interfaces[0]
        loop0.admin_up()
        self.poll_for(
            "hloop0 up", lambda: is_interface_up(self.ns_name, "hloop0"), True
        )

        for mtu in (4000, 1500, 9000):
            loop0.set_l3_mtu(mtu)
            self.poll_for(
                f"hloop0 mtu {mtu}",
                lambda: get_interface_mtu(self.ns_name, "hloop0"),
                mtu,
            )

        # Cleanup
        loop0.admin_down()

    def test_lcp_sync_ipv4_addr(self):
        """VPP IPv4 address changes sync to Linux"""
        loop0 = self.lo_interfaces[0]
        prefix_a, prefix_b = self.loop0_prefixes_v4
        tuple_a = _prefix_tuple(prefix_a)
        tuple_b = _prefix_tuple(prefix_b)

        loop0.admin_up()
        self.poll_for(
            "hloop0 up", lambda: is_interface_up(self.ns_name, "hloop0"), True
        )

        # Initially no IPv4 addresses
        self.poll_for(
            "hloop0 no initial ipv4",
            lambda: get_interface_addresses(self.ns_name, "hloop0", family="inet"),
            [],
        )

        # Add first IPv4 address
        self._add_addr(loop0.sw_if_index, prefix_a)
        self.poll_for(
            f"hloop0 has {prefix_a}",
            lambda: sorted(
                get_interface_addresses(self.ns_name, "hloop0", family="inet")
            ),
            [tuple_a],
        )

        # Add second IPv4 address
        self._add_addr(loop0.sw_if_index, prefix_b)
        self.poll_for(
            "hloop0 has both ipv4",
            lambda: sorted(
                get_interface_addresses(self.ns_name, "hloop0", family="inet")
            ),
            sorted([tuple_a, tuple_b]),
        )

        # Delete first address
        self._del_addr(loop0.sw_if_index, prefix_a)
        self.poll_for(
            f"hloop0 only {prefix_b}",
            lambda: sorted(
                get_interface_addresses(self.ns_name, "hloop0", family="inet")
            ),
            [tuple_b],
        )

        # Delete second address
        self._del_addr(loop0.sw_if_index, prefix_b)
        self.poll_for(
            "hloop0 no ipv4",
            lambda: get_interface_addresses(self.ns_name, "hloop0", family="inet"),
            [],
        )

        # Cleanup
        loop0.admin_down()

    def test_lcp_sync_ipv6_addr(self):
        """VPP IPv6 address changes sync to Linux"""
        loop0 = self.lo_interfaces[0]
        prefix_a, prefix_b = self.loop0_prefixes_v6
        tuple_a = _prefix_tuple(prefix_a)
        tuple_b = _prefix_tuple(prefix_b)

        loop0.admin_up()
        self.poll_for(
            "hloop0 up", lambda: is_interface_up(self.ns_name, "hloop0"), True
        )

        # Initially no global IPv6 addresses (link-local may exist)
        self.poll_for(
            "hloop0 no initial global ipv6",
            lambda: self._get_ipv6_global_addresses("hloop0"),
            [],
        )

        # Add first IPv6 address
        self._add_addr(loop0.sw_if_index, prefix_a)
        self.poll_for(
            f"hloop0 has {prefix_a}",
            lambda: self._get_ipv6_global_addresses("hloop0"),
            [tuple_a],
        )

        # Add second IPv6 address
        self._add_addr(loop0.sw_if_index, prefix_b)
        self.poll_for(
            "hloop0 has both ipv6",
            lambda: self._get_ipv6_global_addresses("hloop0"),
            sorted([tuple_a, tuple_b]),
        )

        # Delete first address
        self._del_addr(loop0.sw_if_index, prefix_a)
        self.poll_for(
            f"hloop0 only {prefix_b}",
            lambda: self._get_ipv6_global_addresses("hloop0"),
            [tuple_b],
        )

        # Delete second address
        self._del_addr(loop0.sw_if_index, prefix_b)
        self.poll_for(
            "hloop0 no global ipv6",
            lambda: self._get_ipv6_global_addresses("hloop0"),
            [],
        )

        # Cleanup
        loop0.admin_down()

    def test_lcp_sync_toggle(self):
        """Disabling and re-enabling lcp-sync triggers full state push"""
        loop0 = self.lo_interfaces[0]
        prefix = self.loop0_toggle_prefix_v4
        prefix_tuple = _prefix_tuple(prefix)
        mtu = self.loop0_toggle_mtu

        # Disable sync
        self.vapi.cli("lcp lcp-sync off")
        try:
            # Make changes while sync is off
            loop0.admin_up()
            loop0.set_l3_mtu(mtu)
            self._add_addr(loop0.sw_if_index, prefix)

            # Give time for any spurious sync
            self.sleep(0.5)

            # Verify Linux side did NOT get the changes
            self.assertFalse(is_interface_up(self.ns_name, "hloop0"))
            self.assertNotEqual(get_interface_mtu(self.ns_name, "hloop0"), mtu)
            ipv4_addrs = get_interface_addresses(self.ns_name, "hloop0", family="inet")
            self.assertNotIn(prefix_tuple, ipv4_addrs)

            # Re-enable sync (triggers lcp_itf_pair_sync_state_all)
            self.vapi.cli("lcp lcp-sync on")

            # Now poll for the state to appear
            self.poll_for(
                "hloop0 up after re-sync",
                lambda: is_interface_up(self.ns_name, "hloop0"),
                True,
            )
            self.poll_for(
                f"hloop0 mtu {mtu} after re-sync",
                lambda: get_interface_mtu(self.ns_name, "hloop0"),
                mtu,
            )
            self.poll_for(
                f"hloop0 has {prefix} after re-sync",
                lambda: get_interface_addresses(self.ns_name, "hloop0", family="inet"),
                [prefix_tuple],
            )

            # Cleanup VPP state
            self._del_addr(loop0.sw_if_index, prefix)
            loop0.admin_down()
        finally:
            self.vapi.cli("lcp lcp-sync on")


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPLinuxToVPP(TestLinuxCPNetNSBase):
    """Linux CP Linux-to-VPP Sync"""

    # Initial IPv4 assignments so routes/neighbors can be added on the Linux side.
    loop0_prefix_v4 = "10.10.1.2/24"
    loop1_prefix_v4 = "10.20.1.2/24"
    # IPv6 address needed on loop0 for the NDP neighbor test.
    loop0_prefix_v6 = "2001:db8:10::2/64"
    # Neighbors added from the Linux side to verify they sync to VPP.
    loop0_neighbor_v4 = "10.10.1.100"
    loop0_neighbor_v4_mac = "02:01:02:03:04:05"
    loop0_neighbor_v6 = "2001:db8:10::100"
    loop0_neighbor_v6_mac = "02:01:02:03:04:06"
    # Addresses added on the Linux side to verify they sync to VPP.
    loop0_linux_added_v4 = "10.10.5.1/24"
    loop0_linux_added_v6 = "2001:db8:20::1/64"
    # Special route types synced from Linux to VPP.
    route_blackhole = "192.168.50.0/24"
    route_unreachable = "192.168.51.0/24"
    route_prohibit = "192.168.52.0/24"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_loopback_interfaces(2)
        cls.vapi.cli(f"lcp create loop0 host-if hloop0 netns {cls.ns_name}")
        cls.vapi.cli(f"lcp create loop1 host-if hloop1 netns {cls.ns_name}")

        # Configure IPs and bring up so routes/neighbors can be added
        cls.vapi.sw_interface_add_del_address(
            sw_if_index=cls.lo_interfaces[0].sw_if_index, prefix=cls.loop0_prefix_v4
        )
        cls.vapi.sw_interface_add_del_address(
            sw_if_index=cls.lo_interfaces[1].sw_if_index, prefix=cls.loop1_prefix_v4
        )
        for lo in cls.lo_interfaces:
            lo.admin_up()

    def _route_exists(self, prefix):
        """Check if an exact route exists in VPP FIB."""
        try:
            self.vapi.api(
                self.vapi.papi.ip_route_lookup,
                {"table_id": 0, "exact": True, "prefix": prefix},
            )
            return True
        except Exception:
            return False

    def test_linux_to_vpp_route_blackhole(self):
        """Linux blackhole route syncs to VPP as DROP"""
        add_namespace_route(self.ns_name, self.route_blackhole, route_type="blackhole")

        lookup_addr = str(ip_interface(self.route_blackhole).network[1]) + "/32"
        self.verify_paths(lookup_addr, dict(type=FibPathType.FIB_PATH_TYPE_DROP))

        # Verify delete is also synced
        del_namespace_route(self.ns_name, self.route_blackhole)
        self.poll_for(
            "blackhole route removed from VPP",
            lambda: self._route_exists(self.route_blackhole),
            False,
        )

    def test_linux_to_vpp_route_unreachable(self):
        """Linux unreachable route syncs to VPP as ICMP_UNREACH"""
        add_namespace_route(
            self.ns_name, self.route_unreachable, route_type="unreachable"
        )

        lookup_addr = str(ip_interface(self.route_unreachable).network[1]) + "/32"
        self.verify_paths(
            lookup_addr, dict(type=FibPathType.FIB_PATH_TYPE_ICMP_UNREACH)
        )

        # Verify delete is also synced
        del_namespace_route(self.ns_name, self.route_unreachable)
        self.poll_for(
            "unreachable route removed from VPP",
            lambda: self._route_exists(self.route_unreachable),
            False,
        )

    def test_linux_to_vpp_route_prohibit(self):
        """Linux prohibit route syncs to VPP as ICMP_PROHIBIT"""
        add_namespace_route(self.ns_name, self.route_prohibit, route_type="prohibit")

        lookup_addr = str(ip_interface(self.route_prohibit).network[1]) + "/32"
        self.verify_paths(
            lookup_addr, dict(type=FibPathType.FIB_PATH_TYPE_ICMP_PROHIBIT)
        )

        # Verify delete is also synced
        del_namespace_route(self.ns_name, self.route_prohibit)
        self.poll_for(
            "prohibit route removed from VPP",
            lambda: self._route_exists(self.route_prohibit),
            False,
        )

    def _find_neighbor(self, sw_if_index, nbr_addr, mac=None):
        """Find a neighbor entry in VPP regardless of static/dynamic flag."""
        ip_addr = ip_address(nbr_addr)
        nbrs = self.vapi.ip_neighbor_dump(sw_if_index=sw_if_index, af=ip_addr.vapi_af)
        for n in nbrs:
            if (
                sw_if_index == n.neighbor.sw_if_index
                and ip_addr == n.neighbor.ip_address
            ):
                if mac is None or mac == str(n.neighbor.mac_address):
                    return True
        return False

    def test_linux_to_vpp_neighbor_ipv4(self):
        """Linux ARP neighbor entries sync to VPP"""
        lo0_idx = self.lo_interfaces[0].sw_if_index
        nbr = self.loop0_neighbor_v4

        # Add static ARP entry in namespace
        add_namespace_neighbor(self.ns_name, "hloop0", nbr, self.loop0_neighbor_v4_mac)

        self.poll_for(
            f"neighbor {nbr} in VPP",
            lambda: self._find_neighbor(lo0_idx, nbr, mac=self.loop0_neighbor_v4_mac),
            True,
        )

        # Delete the neighbor
        del_namespace_neighbor(self.ns_name, "hloop0", nbr)

        self.poll_for(
            f"neighbor {nbr} removed from VPP",
            lambda: self._find_neighbor(lo0_idx, nbr),
            False,
        )

    def test_linux_to_vpp_neighbor_ipv6(self):
        """Linux NDP neighbor entries sync to VPP"""
        loop0 = self.lo_interfaces[0]
        nbr = self.loop0_neighbor_v6

        # Need an IPv6 address on the interface for NDP
        self.vapi.sw_interface_add_del_address(
            sw_if_index=loop0.sw_if_index, prefix=self.loop0_prefix_v6
        )

        add_namespace_neighbor(self.ns_name, "hloop0", nbr, self.loop0_neighbor_v6_mac)

        self.poll_for(
            f"neighbor {nbr} in VPP",
            lambda: self._find_neighbor(
                loop0.sw_if_index, nbr, mac=self.loop0_neighbor_v6_mac
            ),
            True,
        )

        del_namespace_neighbor(self.ns_name, "hloop0", nbr)

        self.poll_for(
            f"neighbor {nbr} removed from VPP",
            lambda: self._find_neighbor(loop0.sw_if_index, nbr),
            False,
        )

        # Cleanup
        self.vapi.sw_interface_add_del_address(
            sw_if_index=loop0.sw_if_index, prefix=self.loop0_prefix_v6, is_add=0
        )

    def test_linux_to_vpp_ipv4_addr(self):
        """Linux IPv4 address changes sync to VPP"""
        lo0_idx = self.lo_interfaces[0].sw_if_index
        prefix = self.loop0_linux_added_v4

        # Add an address from the Linux side
        add_namespace_address(self.ns_name, "hloop0", prefix)

        self.poll_for(
            f"{prefix} on loop0 in VPP",
            lambda: any(
                str(a.prefix) == prefix
                for a in self.vapi.ip_address_dump(lo0_idx, is_ipv6=False)
            ),
            True,
        )

        # Delete the address from Linux side
        del_namespace_address(self.ns_name, "hloop0", prefix)

        self.poll_for(
            f"{prefix} removed from loop0 in VPP",
            lambda: any(
                str(a.prefix) == prefix
                for a in self.vapi.ip_address_dump(lo0_idx, is_ipv6=False)
            ),
            False,
        )

    def test_linux_to_vpp_ipv6_addr(self):
        """Linux IPv6 address changes sync to VPP"""
        lo0_idx = self.lo_interfaces[0].sw_if_index
        prefix = self.loop0_linux_added_v6

        # Add an IPv6 address from the Linux side
        add_namespace_address(self.ns_name, "hloop0", prefix)

        self.poll_for(
            f"{prefix} on loop0 in VPP",
            lambda: any(
                str(a.prefix) == prefix
                for a in self.vapi.ip_address_dump(lo0_idx, is_ipv6=True)
            ),
            True,
        )

        # Delete the address from Linux side
        del_namespace_address(self.ns_name, "hloop0", prefix)

        self.poll_for(
            f"{prefix} removed from loop0 in VPP",
            lambda: any(
                str(a.prefix) == prefix
                for a in self.vapi.ip_address_dump(lo0_idx, is_ipv6=True)
            ),
            False,
        )


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPPairManagement(TestLinuxCPNetNSBase):
    """Linux CP Interface Pair Management"""

    def _get_lcp_pairs(self):
        """Get all LCP pairs as a list of dicts."""
        return list(self.vapi.vpp.details_iter(self.vapi.lcp_itf_pair_get))

    def _find_lcp_pair(self, phy_sw_if_index):
        """Find an LCP pair by phy sw_if_index."""
        for p in self._get_lcp_pairs():
            if p.phy_sw_if_index == phy_sw_if_index:
                return p
        return None

    def test_pair_create_delete_tun(self):
        """Create and delete TUN LCP pair on loopback"""
        self.create_loopback_interfaces(1)
        lo = self.lo_interfaces[0]

        # Create LCP pair in TUN mode
        self.vapi.cli(f"lcp create {lo.name} host-if htun0 netns {self.ns_name} tun")

        # Verify pair exists in API with correct type
        pair = self._find_lcp_pair(lo.sw_if_index)
        self.assertIsNotNone(pair, "LCP pair should exist")
        self.assertEqual(pair.host_if_name, "htun0")
        self.assertEqual(pair.host_if_type, 1, "host_if_type should be TUN (1)")

        # Verify host interface exists in namespace
        self.assertTrue(
            interface_exists(self.ns_name, "htun0"),
            "htun0 should exist in namespace",
        )

        # Delete the pair
        self.vapi.cli(f"lcp delete {lo.name}")

        # Verify pair is gone
        self.assertIsNone(
            self._find_lcp_pair(lo.sw_if_index),
            "LCP pair should be gone after delete",
        )

        # Verify host interface is gone
        self.poll_for(
            "htun0 gone from namespace",
            lambda: interface_exists(self.ns_name, "htun0"),
            False,
        )

    def test_pair_create_delete_tap(self):
        """Create and delete TAP LCP pair on pg interface"""
        self.create_pg_interfaces(range(1))
        pg = self.pg_interfaces[0]

        # Create LCP pair (TAP mode, default for ethernet)
        self.vapi.cli(f"lcp create {pg.name} host-if htap0 netns {self.ns_name}")

        # Verify pair exists in API with correct type
        pair = self._find_lcp_pair(pg.sw_if_index)
        self.assertIsNotNone(pair, "LCP pair should exist")
        self.assertEqual(pair.host_if_name, "htap0")
        self.assertEqual(pair.host_if_type, 0, "host_if_type should be TAP (0)")

        # Verify host interface exists in namespace
        self.assertTrue(
            interface_exists(self.ns_name, "htap0"),
            "htap0 should exist in namespace",
        )

        # Delete the pair
        self.vapi.cli(f"lcp delete {pg.name}")

        # Verify pair is gone
        self.assertIsNone(
            self._find_lcp_pair(pg.sw_if_index),
            "LCP pair should be gone after delete",
        )

        # Verify host interface is gone
        self.poll_for(
            "htap0 gone from namespace",
            lambda: interface_exists(self.ns_name, "htap0"),
            False,
        )

    def test_pair_vlan_subinterface(self):
        """Create LCP pairs for VLAN sub-interfaces"""
        self.create_pg_interfaces(range(1))
        pg = self.pg_interfaces[0]

        # Create parent LCP pair
        self.vapi.cli(f"lcp create {pg.name} host-if hpg0 netns {self.ns_name}")
        self.assertTrue(interface_exists(self.ns_name, "hpg0"))

        # Create VLAN sub-interface via API (sets exact-match)
        r = self.vapi.create_vlan_subif(pg.sw_if_index, 100)
        sub_sw_if_index = r.sw_if_index

        # Create LCP pair for the sub-interface
        self.vapi.cli(f"lcp create pg0.100 host-if hpg0.100 netns {self.ns_name}")

        # Verify sub-interface pair exists
        pair = self._find_lcp_pair(sub_sw_if_index)
        self.assertIsNotNone(pair, "sub-interface LCP pair should exist")

        # Verify VLAN host interface exists in namespace
        self.poll_for(
            "hpg0.100 exists in namespace",
            lambda: interface_exists(self.ns_name, "hpg0.100"),
            True,
        )

        # Delete sub-interface pair
        self.vapi.cli("lcp delete pg0.100")
        self.assertIsNone(self._find_lcp_pair(sub_sw_if_index))
        self.poll_for(
            "hpg0.100 gone from namespace",
            lambda: interface_exists(self.ns_name, "hpg0.100"),
            False,
        )

        # Clean up
        self.vapi.delete_subif(sub_sw_if_index)
        self.vapi.cli(f"lcp delete {pg.name}")

    def test_pair_auto_subinterface(self):
        """lcp-auto-subint creates pairs automatically for new sub-interfaces"""
        self.create_pg_interfaces(range(1))
        pg = self.pg_interfaces[0]

        # Enable auto sub-interface creation
        self.vapi.cli("lcp lcp-auto-subint on")
        try:
            # Create parent LCP pair
            self.vapi.cli(f"lcp create {pg.name} host-if hauto0 netns {self.ns_name}")
            self.assertTrue(interface_exists(self.ns_name, "hauto0"))

            # Create VLAN sub-interface — LCP pair should be auto-created
            r = self.vapi.create_vlan_subif(pg.sw_if_index, 200)
            sub_sw_if_index = r.sw_if_index

            # Poll for the auto-created LCP pair
            self.poll_for(
                "auto sub-interface LCP pair exists",
                lambda: self._find_lcp_pair(sub_sw_if_index) is not None,
                True,
            )

            # Verify the auto-created host interface name is hauto0.200
            pair = self._find_lcp_pair(sub_sw_if_index)
            self.assertIsNotNone(pair)
            self.assertEqual(
                pair.host_if_name,
                "hauto0.200",
                "auto-created host interface should be named hauto0.200",
            )

            # Verify the VLAN interface exists in namespace
            self.poll_for(
                "hauto0.200 exists in namespace",
                lambda: interface_exists(self.ns_name, "hauto0.200"),
                True,
            )

            # Delete the VPP sub-interface — auto pair should be cleaned up
            self.vapi.delete_subif(sub_sw_if_index)

            self.poll_for(
                "auto sub-interface LCP pair removed",
                lambda: self._find_lcp_pair(sub_sw_if_index) is not None,
                False,
            )

            # Verify the Linux VLAN interface is also removed
            self.poll_for(
                "hauto0.200 gone from namespace",
                lambda: interface_exists(self.ns_name, "hauto0.200"),
                False,
            )

            self.vapi.cli(f"lcp delete {pg.name}")
        finally:
            self.vapi.cli("lcp lcp-auto-subint off")


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
@unittest.skipIf("linux-cp" in config.excluded_plugins, "Exclude linux-cp plugin tests")
class TestLinuxCPOSPFMcast(TestLinuxCPNetNSBase):
    """Linux CP OSPF multicast bi-directional traffic"""

    ospf_ip_proto = IP_PROTOS.ospf
    ospf_mcast_ip4 = "224.0.0.5"
    ospf_mcast_mac = "01:00:5e:00:00:05"
    ospf_host_ip4 = "172.16.1.10"
    ospf_router_ip4 = "172.16.1.1"

    extra_vpp_plugin_config = [
        "plugin linux_cp_plugin.so { enable }",
        "plugin linux_nl_plugin.so { enable }",
    ]

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.create_pg_interfaces(range(1))
        cls.phy = cls.pg_interfaces[0]
        cls.phy.admin_up()
        cls.vapi.lcp_itf_pair_add_del_v3(
            is_add=True,
            sw_if_index=cls.phy.sw_if_index,
            host_if_name="hospf",
            host_if_type=0,
            netns=cls.ns_name,
        )
        cls.logger.info("lcp:\n%s", cls.vapi.cli("show lcp"))
        cls.hospf_mac = get_interface_info(cls.ns_name, "hospf")["address"]
        add_namespace_address(cls.ns_name, "hospf", cls.ospf_host_ip4 + "/24")
        set_interface_up(cls.ns_name, "hospf")
        for _ in range(20):
            if any(
                str(a.prefix) == cls.ospf_host_ip4 + "/24"
                for a in cls.vapi.ip_address_dump(cls.phy.sw_if_index, is_ipv6=False)
            ):
                break
            cls.sleep(0.1)
        cls.host_if = HostInterface(cls, cls.ns_name, "hospf")

    def tearDown(self):
        self.host_if.disable_capture()
        super().tearDown()

    def _is_non_ospf_pkt(self, p):
        return not (p.haslayer(IP) and p[IP].proto == self.ospf_ip_proto)

    def _mcast_ospf_pkt(self, src_mac, src_ip):
        return (
            Ether(src=src_mac, dst=self.ospf_mcast_mac)
            / IP(src=src_ip, dst=self.ospf_mcast_ip4, proto=self.ospf_ip_proto, ttl=64)
            / Raw(b"\x02" + b"\x00" * 23)
        )

    def test_ospf_mcast_host_to_phy(self):
        """OSPF multicast host-to-phy"""
        self.logger.info("MFIB:\n%s", self.vapi.cli("show ip mfib"))

        pkt = self._mcast_ospf_pkt(self.hospf_mac, self.ospf_host_ip4)

        self.host_if.add_stream([pkt])
        self.phy.enable_capture()
        self.host_if.start()

        captured = self.phy.get_capture(
            expected_count=1,
            timeout=2,
            filter_out_fn=self._is_non_ospf_pkt,
        )
        rx = captured[0]
        self.assertEqual(rx[Ether].dst, self.ospf_mcast_mac)
        self.assertEqual(rx[IP].dst, self.ospf_mcast_ip4)
        self.assertEqual(rx[IP].proto, self.ospf_ip_proto)

    def test_ospf_mcast_phy_to_host(self):
        """OSPF multicast phy-to-host"""
        self.logger.info("MFIB:\n%s", self.vapi.cli("show ip mfib"))

        pkt = self._mcast_ospf_pkt(self.phy.remote_mac, self.ospf_router_ip4)

        self.host_if.enable_capture()
        self.phy.add_stream([pkt])
        self.pg_start(trace=False)

        captured = self.host_if.get_capture(
            expected_count=1,
            timeout=5,
            filter_out_fn=self._is_non_ospf_pkt,
        )
        rx = captured[0]
        self.assertEqual(rx[Ether].dst, self.ospf_mcast_mac)
        self.assertEqual(rx[IP].dst, self.ospf_mcast_ip4)
        self.assertEqual(rx[IP].proto, self.ospf_ip_proto)


class TestLinuxCPSRv6Base(TestLinuxCPNetNSBase):
    """Two pg interfaces with Linux pairs: pg0 to the core in table 0,
    pg1 to a customer in table 100, which is VRF vrf100 in Linux."""

    vrf = 100
    encap_source = "2001:db8:ff::1"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.vapi.cli(f"ip table add {cls.vrf}")
        cls.vapi.cli(f"ip6 table add {cls.vrf}")
        cls.create_pg_interfaces(range(2))
        cls.pg1.set_table_ip4(cls.vrf)
        cls.pg1.set_table_ip6(cls.vrf)
        # The kernel sends a DAD solicitation up to a second after an address
        # is added, and the captures of the tests would count it.
        cls.ns_run("sysctl", "-w", "net.ipv6.conf.default.accept_dad=0")
        cls.set_up_linux()

        cls.pg0.config_ip6()
        cls.pg1.config_ip4()
        cls.pg1.config_ip6()

    @classmethod
    def set_up_linux(cls):
        cls.create_pairs()
        # Joining a VRF cycles the Linux interface, which drops its IPv6
        # addresses. So it joins before lcp-sync copies the addresses.
        cls.create_vrf_device()
        cls.join_vrf()

    @classmethod
    def create_pairs(cls):
        for pg in cls.pg_interfaces:
            cls.vapi.cli(f"lcp create {pg.name} host-if h{pg.name} netns {cls.ns_name}")
            pg.admin_up()

    @classmethod
    def create_vrf_device(cls):
        cls.ns_run("sysctl", "-w", "net.vrf.strict_mode=1")
        cls.ns_ip("link", "add", "vrf100", "type", "vrf", "table", str(cls.vrf))
        cls.ns_ip("link", "set", "vrf100", "up")

    @classmethod
    def join_vrf(cls):
        cls.ns_ip("link", "set", "hpg1", "master", "vrf100")

    def setUp(self):
        super().setUp()
        self.add_linux_neighbors()

    def add_linux_neighbors(self):
        neighbors = (
            (self.pg0, self.pg0.remote_ip6),
            (self.pg1, self.pg1.remote_ip4),
            (self.pg1, self.pg1.remote_ip6),
        )
        for pg, ip in neighbors:
            self.ns_ip(
                "neigh",
                "replace",
                ip,
                "lladdr",
                pg.remote_mac,
                "dev",
                f"h{pg.name}",
                "nud",
                "permanent",
            )
        for pg, ip in neighbors:
            self.poll_for(
                f"neighbor {ip} on {pg.name} in VPP",
                lambda: find_nbr(
                    self, pg.sw_if_index, ip, is_static=1, mac=pg.remote_mac
                ),
                True,
                timeout=5,
            )

    def tearDown(self):
        # Routes that a failed test leaves would change the counts of the next test.
        for family, table in (
            ("-4", str(self.vrf)),
            ("-6", str(self.vrf)),
            ("-6", "main"),
        ):
            self.ns_ip(family, "route", "flush", "table", table, "proto", "boot")
        self.wait_srv6_counts("no SRv6 state left", 0, 0, 0)
        super().tearDown()

    @classmethod
    def ns_run(cls, *cmd):
        subprocess.run(["ip", "netns", "exec", cls.ns_name, *cmd], check=True)

    @classmethod
    def ns_ip(cls, *args):
        cls.ns_run("ip", *args)

    def srv6_counts(self):
        """Routes, policies and local SIDs that linux-nl has in VPP."""
        out = self.vapi.cli("show lcp srv6")
        m = re.search(r"(\d+) routes, (\d+) policies, (\d+) local SIDs", out)
        return tuple(int(n) for n in m.groups()) if m else out

    def wait_srv6_counts(self, description, routes, policies, local_sids):
        self.poll_for(
            description, self.srv6_counts, (routes, policies, local_sids), timeout=5
        )

    def localsid_behaviors(self):
        return {str(ls.addr): ls.behavior for ls in self.vapi.sr_localsids_dump()}

    def core_route(self, prefix):
        """A route to another node's locator through pg0."""
        self.ns_ip(
            "-6", "route", "add", prefix, "via", self.pg0.remote_ip6, "dev", "hpg0"
        )

    def customer_packet(self, dst):
        ip = IP if ":" not in dst else IPv6
        src = self.pg1.remote_ip4 if ip is IP else self.pg1.remote_ip6
        return (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / ip(src=src, dst=dst)
            / UDP(sport=1234, dport=5678)
            / Raw(b"\xa5" * 64)
        )

    def core_packet(self, dst, inner, srh=None):
        p = Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac) / IPv6(
            src=self.pg0.remote_ip6, dst=dst
        )
        if srh is not None:
            p /= srh
        return p / inner / UDP(sport=1234, dport=5678) / Raw(b"\xa5" * 64)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPSRv6(TestLinuxCPSRv6Base):
    """Linux CP SRv6 routes"""

    extra_vpp_config = [
        "linux-nl-srv6",
        "{",
        "bsid-prefix",
        "fc00:ffff::/64",
        "encap-source",
        TestLinuxCPSRv6Base.encap_source,
        "}",
    ]

    def encap_route(self, op, prefix, segs, family="-4", metric=None):
        self.ns_ip(
            family,
            "route",
            op,
            prefix,
            "vrf",
            "vrf100",
            *(("metric", str(metric)) if metric is not None else ()),
            "encap",
            "seg6",
            "mode",
            "encap",
            "segs",
            segs,
            "via",
            "inet6",
            self.pg0.remote_ip6,
            "dev",
            "hpg0",
        )

    def plain_route(self, op, prefix, metric):
        self.ns_ip(
            "-4",
            "route",
            op,
            prefix,
            "vrf",
            "vrf100",
            "metric",
            str(metric),
            "via",
            self.pg1.remote_ip4,
            "dev",
            "hpg1",
        )

    def fib_sources(self, prefix):
        """Paths of each FIB source of the exact entry of prefix in the VRF."""
        out = self.vapi.cli(f"show ip fib table {self.vrf} {prefix}")
        sources = {}
        source = None
        in_entry = False
        for line in out.splitlines():
            if not line[:1].isspace():
                in_entry = line.startswith(f"{prefix} ")
                source = None
            elif in_entry and re.match(r"^  \S+ refs:", line):
                source = line.split()[0]
                sources[source] = []
            elif in_entry and source is not None and "path:[" in line:
                sources[source].append(line.strip())
        return sources

    def wait_fib_paths(self, description, prefix, source, n_paths):
        def paths():
            return len(self.fib_sources(prefix).get(source, []))

        self.poll_for(description, paths, n_paths, timeout=5)

    def verify_encapsulated(self, rx, sids, inner_dst):
        for p in rx:
            self.assertEqual(p[IPv6].src, self.encap_source)
            self.assertEqual(p[IPv6].dst, sids[0])
            if len(sids) == 1:
                self.assertNotIn(IPv6ExtHdrSegmentRouting, p)
            else:
                srh = p[IPv6ExtHdrSegmentRouting]
                self.assertEqual(srh.addresses, list(reversed(sids)))
                self.assertEqual(srh.segleft, len(sids) - 1)
            inner = p[IPv6].payload
            if isinstance(inner, IPv6ExtHdrSegmentRouting):
                inner = inner.payload
            self.assertEqual(inner.dst, inner_dst)

    def test_srv6_encap_ipv4(self):
        """IPv4 route with an SRv6 encapsulation in a VRF"""
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", "10.200.0.0/24", "fc00:0:2:40::")
        self.wait_srv6_counts("route and policy", 1, 1, 0)

        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.200.0.5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.200.0.5")

        self.ns_ip("-4", "route", "del", "10.200.0.0/24", "vrf", "vrf100")
        self.wait_srv6_counts("route and policy removed", 0, 0, 0)
        self.send_and_assert_no_replies(self.pg1, [self.customer_packet("10.200.0.5")])

    def test_srv6_encap_ipv6_srh(self):
        """IPv6 route with two segments, which needs an SRH"""
        sids = ["fc00:0:2:41::", "fc00:0:3:40::"]
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", "2001:db8:200::/64", ",".join(sids), family="-6")
        self.wait_srv6_counts("route and policy", 1, 1, 0)

        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("2001:db8:200::5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, sids, "2001:db8:200::5")

        self.ns_ip("-6", "route", "del", "2001:db8:200::/64", "vrf", "vrf100")
        self.wait_srv6_counts("route and policy removed", 0, 0, 0)

    def test_srv6_encap_replace(self):
        """Routes share a policy and change between SRv6 and plain"""
        self.core_route("fc00:0:2::/48")
        self.core_route("fc00:0:3::/48")
        self.encap_route("add", "10.201.0.0/24", "fc00:0:2:40::")
        self.encap_route("add", "10.202.0.0/24", "fc00:0:2:40::")
        self.wait_srv6_counts("two routes, one policy", 2, 1, 0)

        self.ns_ip(
            "-4",
            "route",
            "replace",
            "10.201.0.0/24",
            "vrf",
            "vrf100",
            "via",
            self.pg1.remote_ip4,
            "dev",
            "hpg1",
        )
        self.wait_srv6_counts("plain route replaced SRv6", 1, 1, 0)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.201.0.5")], self.pg1
        )
        self.assertNotIn(IPv6, rx[0])

        self.encap_route("replace", "10.201.0.0/24", "fc00:0:3:40::")
        self.wait_srv6_counts("SRv6 route replaced plain", 2, 2, 0)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.201.0.5")], self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:3:40::"], "10.201.0.5")

        self.encap_route("replace", "10.201.0.0/24", "fc00:0:2:40::")
        self.wait_srv6_counts("segments replaced", 2, 1, 0)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.201.0.5")], self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.201.0.5")

        # the same segments again, as when only the IGP next hop changes
        self.encap_route("replace", "10.201.0.0/24", "fc00:0:2:40::")
        self.wait_srv6_counts("same route again", 2, 1, 0)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.201.0.5")], self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.201.0.5")

        for prefix in ("10.201.0.0/24", "10.202.0.0/24"):
            self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100")
        self.wait_srv6_counts("routes removed", 0, 0, 0)

    def test_srv6_encap_multipath(self):
        """Multipath route with one segment list per next hop"""
        self.core_route("fc00:0:2::/48")
        self.core_route("fc00:0:3::/48")
        nexthops = []
        for sid in ("fc00:0:2:40::", "fc00:0:3:40::"):
            nexthops += [
                "nexthop",
                "encap",
                "seg6",
                "mode",
                "encap",
                "segs",
                sid,
                "via",
                "inet6",
                self.pg0.remote_ip6,
                "dev",
                "hpg0",
            ]
        self.ns_ip("-4", "route", "add", "10.203.0.0/24", "vrf", "vrf100", *nexthops)
        self.wait_srv6_counts("route with two policies", 1, 2, 0)

        pkts = [self.customer_packet("10.203.0.5") / Raw(bytes([i])) for i in range(64)]
        for i, p in enumerate(pkts):
            p[UDP].sport = 1000 + i
        rx = self.send_and_expect(self.pg1, pkts, self.pg0)
        self.assertEqual({p[IPv6].dst for p in rx}, {"fc00:0:2:40::", "fc00:0:3:40::"})

        self.ns_ip("-4", "route", "del", "10.203.0.0/24", "vrf", "vrf100")
        self.wait_srv6_counts("route removed", 0, 0, 0)

    def fib_check(self):
        """SRv6 paths missing from the FIB and exclusive paths without a route."""
        out = self.vapi.cli("show lcp srv6")
        m = re.search(
            r"FIB check: (\d+) SRv6 paths missing, (\d+) exclusive paths without a route",
            out,
        )
        return tuple(int(n) for n in m.groups()) if m else out

    def fib_repairs(self):
        """Paths that the end of a resync added and removed so far."""
        out = self.vapi.cli("show lcp srv6")
        m = re.search(
            r"FIB repairs: (\d+) SRv6 paths added, (\d+) exclusive paths removed", out
        )
        return tuple(int(n) for n in m.groups()) if m else out

    def test_srv6_resync_keeps_fib(self):
        """A resync keeps the SRv6 paths in the FIB without repairs"""
        prefix = "10.214.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route", 1, 1, 0)
        repairs = self.fib_repairs()

        self.resync()
        self.assertEqual((0, 0), self.fib_check())
        self.assertEqual(repairs, self.fib_repairs())
        self.wait_fib_paths("SRv6 path kept", prefix, "lcp-rt", 1)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.214.0.5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.214.0.5")

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_srv6_counts("SRv6 route removed", 0, 0, 0)

    def test_srv6_missing_fib_path(self):
        """A path that is missing from the FIB comes back on a replace that changes it and on a resync"""
        prefix = "10.215.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route", 1, 1, 0)

        self.vapi.cli(f"test lcp srv6 fib-remove {prefix} table {self.vrf}")
        self.wait_fib_paths("path removed from the FIB", prefix, "lcp-rt", 0)
        self.assertEqual((1, 0), self.fib_check())

        self.ns_ip(
            "-4",
            "route",
            "replace",
            prefix,
            "vrf",
            "vrf100",
            "metric",
            "20",
            "encap",
            "seg6",
            "mode",
            "encap",
            "segs",
            "fc00:0:2:41::",
            "via",
            "inet6",
            self.pg0.remote_ip6,
            "dev",
            "hpg0",
        )
        self.wait_fib_paths("path back after a replace", prefix, "lcp-rt", 1)
        self.assertEqual((0, 0), self.fib_check())

        self.vapi.cli(f"test lcp srv6 fib-remove {prefix} table {self.vrf}")
        self.wait_fib_paths("path removed again", prefix, "lcp-rt", 0)
        self.resync()
        self.wait_fib_paths("path back after a resync", prefix, "lcp-rt", 1)
        self.assertEqual((0, 0), self.fib_check())
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.215.0.5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:41::"], "10.215.0.5")

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_srv6_counts("SRv6 route removed", 0, 0, 0)
        self.wait_fib_paths("entry removed", prefix, "lcp-rt", 0)

    def test_srv6_orphan_fib_path(self):
        """An exclusive path without a route is counted and a resync removes it"""
        prefix = "10.216.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route", 1, 1, 0)

        self.vapi.cli(f"test lcp srv6 state-remove {prefix} table {self.vrf}")
        self.wait_srv6_counts("route forgotten", 0, 0, 0)
        self.assertEqual((0, 1), self.fib_check())

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_fib_paths("orphan stays", prefix, "lcp-rt", 1)

        self.resync()
        self.assertEqual((0, 0), self.fib_check())
        self.wait_fib_paths("orphan removed", prefix, "lcp-rt", 0)
        self.assertNotIn("lcp-rt", self.fib_sources(prefix))

    def test_srv6_encap_first_path_add(self):
        """First SRv6 path of a prefix added without replace, as zebra adds it"""
        self.core_route("fc00:0:2::/48")
        for prefix, dst in (
            ("0.0.0.0/0", "198.51.100.5"),
            ("10.210.0.0/24", "10.210.0.5"),
        ):
            self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
            self.wait_srv6_counts(f"route {prefix}", 1, 1, 0)
            self.wait_fib_paths(f"only the SRv6 path in {prefix}", prefix, "lcp-rt", 1)

            rx = self.send_and_expect(
                self.pg1, [self.customer_packet(dst)] * 3, self.pg0
            )
            self.verify_encapsulated(rx, ["fc00:0:2:40::"], dst)

            self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
            self.wait_srv6_counts(f"route {prefix} removed", 0, 0, 0)
            self.wait_fib_paths(f"lcp-rt left {prefix}", prefix, "lcp-rt", 0)
            self.assertNotIn("lcp-rt", self.fib_sources(prefix))
        self.assertEqual({}, self.fib_sources("10.210.0.0/24"))

    def test_srv6_encap_with_plain_route(self):
        """SRv6 and plain routes of one prefix with different metrics"""
        prefix = "10.211.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.plain_route("add", prefix, 100)
        self.wait_fib_paths("plain path", prefix, "lcp-rt", 1)

        self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route", 1, 1, 0)
        self.wait_fib_paths("plain and SRv6 paths", prefix, "lcp-rt", 2)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.211.0.5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.211.0.5")

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_srv6_counts("SRv6 route removed", 0, 0, 0)
        self.wait_fib_paths("plain path left", prefix, "lcp-rt", 1)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.211.0.5")], self.pg1
        )
        self.assertNotIn(IPv6, rx[0])

        self.encap_route("add", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route again", 1, 1, 0)
        self.plain_route("del", prefix, 100)
        self.wait_fib_paths("SRv6 path left", prefix, "lcp-rt", 1)
        rx = self.send_and_expect(
            self.pg1, [self.customer_packet("10.211.0.5")] * 3, self.pg0
        )
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.211.0.5")

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_srv6_counts("SRv6 route removed again", 0, 0, 0)
        self.wait_fib_paths("entry removed", prefix, "lcp-rt", 0)
        self.assertEqual({}, self.fib_sources(prefix))

    def test_srv6_encap_replaces_plain_route(self):
        """An SRv6 route replaces the plain route of the same metric, as zebra does"""
        prefix = "10.213.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.plain_route("add", prefix, 20)
        self.wait_fib_paths("plain path", prefix, "lcp-rt", 1)

        self.encap_route("replace", prefix, "fc00:0:2:40::", metric=20)
        self.wait_srv6_counts("SRv6 route", 1, 1, 0)
        self.wait_fib_paths("only the SRv6 path", prefix, "lcp-rt", 1)
        pkts = [self.customer_packet("10.213.0.5") for i in range(64)]
        for i, p in enumerate(pkts):
            p[UDP].sport = 1000 + i
        rx = self.send_and_expect(self.pg1, pkts, self.pg0)
        self.verify_encapsulated(rx, ["fc00:0:2:40::"], "10.213.0.5")

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100", "metric", "20")
        self.wait_srv6_counts("SRv6 route removed", 0, 0, 0)
        self.wait_fib_paths("entry removed", prefix, "lcp-rt", 0)
        self.assertEqual({}, self.fib_sources(prefix))

    def test_srv6_encap_mixed_next_hops(self):
        """A route with SRv6 and plain next hops is not synced"""
        prefix = "10.212.0.0/24"
        self.core_route("fc00:0:2::/48")
        self.ns_ip(
            "-4",
            "route",
            "add",
            prefix,
            "vrf",
            "vrf100",
            "nexthop",
            "encap",
            "seg6",
            "mode",
            "encap",
            "segs",
            "fc00:0:2:40::",
            "via",
            "inet6",
            self.pg0.remote_ip6,
            "dev",
            "hpg0",
            "nexthop",
            "via",
            self.pg1.remote_ip4,
            "dev",
            "hpg1",
        )
        self.sleep(0.5)
        self.assertEqual((0, 0, 0), self.srv6_counts())
        self.assertEqual({}, self.fib_sources(prefix))

        self.ns_ip("-4", "route", "del", prefix, "vrf", "vrf100")
        self.sleep(0.5)
        self.assertEqual((0, 0, 0), self.srv6_counts())
        self.assertEqual({}, self.fib_sources(prefix))

    def test_srv6_local_dt46(self):
        """End.DT46 decapsulates IPv4 and IPv6 into the VRF"""
        sid = "fc00:0:1:40::"
        self.ns_ip(
            "-6",
            "route",
            "add",
            sid,
            "encap",
            "seg6local",
            "action",
            "End.DT46",
            "vrftable",
            str(self.vrf),
            "dev",
            "vrf100",
        )
        self.wait_srv6_counts("local SID", 0, 0, 1)
        self.assertEqual(
            self.localsid_behaviors().get(sid),
            VppEnum.vl_api_sr_behavior_t.SR_BEHAVIOR_API_DT46,
        )

        for inner, dst in (
            (IP(src="192.0.2.1", dst=self.pg1.remote_ip4), self.pg1.remote_ip4),
            (IPv6(src="2001:db8:9::1", dst=self.pg1.remote_ip6), self.pg1.remote_ip6),
        ):
            rx = self.send_and_expect(
                self.pg0, [self.core_packet(sid, inner)] * 3, self.pg1
            )
            for p in rx:
                self.assertEqual(p[1].dst, dst)

        self.ns_ip("-6", "route", "del", sid)
        self.wait_srv6_counts("local SID removed", 0, 0, 0)
        self.assertNotIn(sid, self.localsid_behaviors())

    def test_srv6_local_dt46_ipv4_to_self(self):
        """IPv4 from a remote VRF through End.DT46 reaches an address of VPP"""
        sid = "fc00:0:1:40::"
        remote_sid = "fc00:0:2:40::"
        remote_host = "10.200.0.5"
        self.core_route("fc00:0:2::/48")
        self.encap_route("add", "10.200.0.0/24", remote_sid)
        self.ns_ip(
            "-6",
            "route",
            "add",
            sid,
            "encap",
            "seg6local",
            "action",
            "End.DT46",
            "vrftable",
            str(self.vrf),
            "dev",
            "vrf100",
        )
        self.wait_srv6_counts("route, policy and local SID", 1, 1, 1)

        echo = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.pg0.remote_ip6, dst=sid)
            / IP(src=remote_host, dst=self.pg1.local_ip4)
            / ICMP(type="echo-request", id=7, seq=1)
            / Raw(b"\xa5" * 32)
        )
        rx = self.send_and_expect(self.pg0, [echo] * 3, self.pg0)
        for p in rx:
            self.assertEqual(p[IPv6].dst, remote_sid)
            self.assertEqual(p[IP].src, self.pg1.local_ip4)
            self.assertEqual(p[IP].dst, remote_host)
            self.assertEqual(p[ICMP].type, 0)

        self.ns_ip("-6", "route", "del", sid)
        self.ns_ip("-4", "route", "del", "10.200.0.0/24", "vrf", "vrf100")
        self.wait_srv6_counts("route, policy and local SID removed", 0, 0, 0)

    def test_srv6_local_end_next_csid(self):
        """End with NEXT-C-SID shifts the C-SIDs (End.uN)"""
        self.core_route("fc00:0:2::/48")
        self.ns_ip(
            "-6",
            "route",
            "add",
            "fc00:0:1::/48",
            "encap",
            "seg6local",
            "action",
            "End",
            "flavors",
            "next-csid",
            "lblen",
            "32",
            "nflen",
            "16",
            "dev",
            "hpg0",
        )
        self.wait_srv6_counts("local SID", 0, 0, 1)
        self.assertEqual(
            self.localsid_behaviors().get("fc00:0:1::"),
            VppEnum.vl_api_sr_behavior_t.SR_BEHAVIOR_API_END_UN,
        )

        inner = IP(src="192.0.2.1", dst="192.0.2.2")
        rx = self.send_and_expect(
            self.pg0, [self.core_packet("fc00:0:1:2:40::", inner)] * 3, self.pg0
        )
        for p in rx:
            self.assertEqual(p[IPv6].dst, "fc00:0:2:40::")

        self.ns_ip("-6", "route", "del", "fc00:0:1::/48")
        self.wait_srv6_counts("local SID removed", 0, 0, 0)

    def test_srv6_local_end_x(self):
        """End.X and End.X with NEXT-C-SID (uA) forward to the neighbor"""
        # The uA SID has no oif, like the SIDs of routing daemons: the next
        # hop is on the device of the route.
        for sid, args in (
            ("fc00:0:1:e000::", ["oif", "hpg0"]),
            (
                "fc00:0:e000::/48",
                ["flavors", "next-csid", "lblen", "32", "nflen", "16"],
            ),
        ):
            self.ns_ip(
                "-6",
                "route",
                "add",
                sid,
                "encap",
                "seg6local",
                "action",
                "End.X",
                "nh6",
                self.pg0.remote_ip6,
                *args,
                "dev",
                "hpg0",
            )
        self.wait_srv6_counts("local SIDs", 0, 0, 2)
        behaviors = self.localsid_behaviors()
        self.assertEqual(
            behaviors.get("fc00:0:1:e000::"),
            VppEnum.vl_api_sr_behavior_t.SR_BEHAVIOR_API_X,
        )
        self.assertEqual(
            behaviors.get("fc00:0:e000::"),
            VppEnum.vl_api_sr_behavior_t.SR_BEHAVIOR_API_UA,
        )

        inner = IP(src="192.0.2.1", dst="192.0.2.2")
        srh = IPv6ExtHdrSegmentRouting(
            addresses=["fc00:0:9:40::", "fc00:0:1:e000::"], segleft=1
        )
        rx = self.send_and_expect(
            self.pg0, [self.core_packet("fc00:0:1:e000::", inner, srh)] * 3, self.pg0
        )
        for p in rx:
            self.assertEqual(p[Ether].dst, self.pg0.remote_mac)
            self.assertEqual(p[IPv6].dst, "fc00:0:9:40::")

        rx = self.send_and_expect(
            self.pg0, [self.core_packet("fc00:0:e000:9:40::", inner)] * 3, self.pg0
        )
        for p in rx:
            self.assertEqual(p[Ether].dst, self.pg0.remote_mac)
            self.assertEqual(p[IPv6].dst, "fc00:0:9:40::")

        self.ns_ip("-6", "route", "del", "fc00:0:1:e000::")
        self.ns_ip("-6", "route", "del", "fc00:0:e000::/48")
        self.wait_srv6_counts("local SIDs removed", 0, 0, 0)

    def test_srv6_unsupported(self):
        """SRv6 routes that VPP cannot program are left out"""
        self.ns_ip(
            "-6",
            "route",
            "add",
            "fc00:0:1:b6::",
            "encap",
            "seg6local",
            "action",
            "End.B6",
            "srh",
            "segs",
            "fc00:0:5::",
            "dev",
            "hpg0",
        )
        self.ns_ip(
            "-6",
            "route",
            "add",
            "2001:db8:300::/64",
            "encap",
            "seg6",
            "mode",
            "inline",
            "segs",
            "fc00:0:5::",
            "dev",
            "hpg0",
        )
        # a supported route after them shows that they were processed
        self.encap_route("add", "10.204.0.0/24", "fc00:0:2:40::")
        self.wait_srv6_counts("only the supported route", 1, 1, 0)
        self.assertNotIn("fc00:0:1:b6::", self.localsid_behaviors())

        self.ns_ip("-6", "route", "del", "fc00:0:1:b6::")
        self.ns_ip("-6", "route", "del", "2001:db8:300::/64")
        self.ns_ip("-4", "route", "del", "10.204.0.0/24", "vrf", "vrf100")
        self.wait_srv6_counts("route removed", 0, 0, 0)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPSRv6NoConfig(TestLinuxCPSRv6Base):
    """Linux CP SRv6 routes without linux-nl-srv6 config"""

    def test_srv6_encap_needs_config(self):
        """Encapsulation needs a BSID prefix and a source; local SIDs do not"""
        self.ns_ip(
            "-4",
            "route",
            "add",
            "10.200.0.0/24",
            "vrf",
            "vrf100",
            "encap",
            "seg6",
            "mode",
            "encap",
            "segs",
            "fc00:0:2:40::",
            "via",
            "inet6",
            self.pg0.remote_ip6,
            "dev",
            "hpg0",
        )
        self.ns_ip(
            "-6",
            "route",
            "add",
            "fc00:0:1:40::",
            "encap",
            "seg6local",
            "action",
            "End.DT46",
            "vrftable",
            str(self.vrf),
            "dev",
            "vrf100",
        )
        self.wait_srv6_counts("only the local SID", 0, 0, 1)
        self.ns_ip("-4", "route", "del", "10.200.0.0/24", "vrf", "vrf100")
        self.ns_ip("-6", "route", "del", "fc00:0:1:40::")
        self.wait_srv6_counts("local SID removed", 0, 0, 0)


@unittest.skipIf(config.skip_netns_tests, "netns not available or disabled from cli")
class TestLinuxCPKernelStateBeforeFirstPair(TestLinuxCPSRv6Base):
    """Linux CP reads the kernel state that is there before the first pair"""

    sid = "fc00:0:1:40::"
    blackhole = "10.201.0.0/24"

    @classmethod
    def set_up_linux(cls):
        cls.create_vrf_device()
        cls.ns_ip(
            "-6",
            "route",
            "add",
            cls.sid,
            "encap",
            "seg6local",
            "action",
            "End.DT46",
            "vrftable",
            str(cls.vrf),
            "dev",
            "vrf100",
        )
        cls.ns_ip("-4", "route", "add", "blackhole", cls.blackhole, "vrf", "vrf100")
        cls.create_pairs()
        cls.join_vrf()

    def vrf_route_paths(self, prefix):
        try:
            route = self.vapi.api(
                self.vapi.papi.ip_route_lookup,
                {"table_id": self.vrf, "exact": True, "prefix": prefix},
            ).route
        except Exception:
            return []
        return [path.type for path in route.paths]

    def test_kernel_state_before_first_pair(self):
        """Local SID and route added before the first pair reach VPP"""
        self.wait_srv6_counts("local SID from before the first pair", 0, 0, 1)
        self.assertEqual(
            self.localsid_behaviors().get(self.sid),
            VppEnum.vl_api_sr_behavior_t.SR_BEHAVIOR_API_DT46,
        )
        self.poll_for(
            "blackhole route from before the first pair",
            lambda: self.vrf_route_paths(self.blackhole),
            [FibPathType.FIB_PATH_TYPE_DROP],
            timeout=5,
        )

        for inner, dst in (
            (IP(src="192.0.2.1", dst=self.pg1.remote_ip4), self.pg1.remote_ip4),
            (IPv6(src="2001:db8:9::1", dst=self.pg1.remote_ip6), self.pg1.remote_ip6),
        ):
            rx = self.send_and_expect(
                self.pg0, [self.core_packet(self.sid, inner)] * 3, self.pg1
            )
            for p in rx:
                self.assertEqual(p[1].dst, dst)
