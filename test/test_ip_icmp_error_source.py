#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 AS38656
"""ICMP error source address of a table"""

import unittest

from scapy.layers.inet import ICMP, IP, UDP, IPerror
from scapy.layers.inet6 import ICMPv6PacketTooBig, ICMPv6TimeExceeded, IPerror6, IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from framework import VppTestCase
from vpp_ip_route import VppIpRoute, VppIpTable, VppRoutePath
from vpp_papi import VppEnum
from vpp_srv6 import SRv6LocalSIDBehaviors, VppSRv6LocalSID

VRF = 10
MISSING_VRF = 20
SID = "a1::10"
EGRESS_MTU = 1456
DEFAULT_MTU = 9000
PACKET_LEN = 1500

SENDER4 = "161.248.40.20"
SENDER4_NET = "161.248.40.16"
DST4 = "198.51.100.1"
SOURCE4 = "192.0.2.99"
OTHER_SOURCE4 = "192.0.2.100"

SENDER6 = "2001:db8:40::20"
SENDER6_NET = "2001:db8:40::"
DST6 = "2001:db8:100::1"
SOURCE6 = "2001:db8:ff::99"

ICMP4_NODE = "ip4-icmp-error"
ICMP6_NODE = "ip6-icmp-error"
NO_SOURCE = "no_source"
UNREACH_SENT4 = "dest_unreach_sent"
TOO_BIG_SENT6 = "packet_too_big_sent"
TTL_EXPIRE_SENT = "ttl_expire_sent"
SHORT_PAYLOAD_LEN = 100

ADDRESS_FAMILY = VppEnum.vl_api_address_family_t

VNET_ERR_NO_SUCH_FIB = -3
VNET_ERR_NO_SUCH_ENTRY = -6
VNET_ERR_INVALID_SRC_ADDRESS = -57


class IcmpErrorSource:
    def __init__(self, test, table_id, address):
        self.test = test
        self.table_id = table_id
        self.address = address

    def add(self):
        self.test.vapi.ip_icmp_error_source_add_del(
            is_add=True, table_id=self.table_id, address=self.address
        )
        self.test.addCleanup(self.remove_if_present)
        return self

    def remove(self):
        self.test.vapi.ip_icmp_error_source_add_del(
            is_add=False, table_id=self.table_id, address=self.address
        )

    def remove_if_present(self):
        for entry in self.test.icmp_error_sources():
            if entry.table_id == self.table_id and str(entry.address) == self.address:
                self.remove()


class TestIpIcmpErrorSource(VppTestCase):
    """ICMP error source address of a table"""

    @classmethod
    def setUpClass(cls):
        super(TestIpIcmpErrorSource, cls).setUpClass()
        cls.create_pg_interfaces(range(3))

    @classmethod
    def tearDownClass(cls):
        super(TestIpIcmpErrorSource, cls).tearDownClass()

    def setUp(self):
        super(TestIpIcmpErrorSource, self).setUp()

        self.tables = [
            VppIpTable(self, VRF).add_vpp_config(),
            VppIpTable(self, VRF, is_ip6=True).add_vpp_config(),
        ]
        self.underlay = self.pg0
        self.egress = self.pg1
        self.sender_side = self.pg2

        self.underlay.admin_up()
        self.underlay.config_ip6()
        self.underlay.disable_ipv6_ra()
        self.underlay.resolve_ndp()

        for intf in (self.egress, self.sender_side):
            intf.set_table_ip4(VRF)
            intf.set_table_ip6(VRF)
            intf.admin_up()
            intf.config_ip4()
            intf.config_ip6()
            intf.disable_ipv6_ra()
            intf.resolve_arp()
            intf.resolve_ndp()
        self.egress.set_l3_mtu(EGRESS_MTU)

        self.routes = [
            VppIpRoute(
                self,
                DST4,
                32,
                [VppRoutePath(self.egress.remote_ip4, self.egress.sw_if_index)],
                table_id=VRF,
            ),
            VppIpRoute(
                self,
                SENDER4_NET,
                28,
                [
                    VppRoutePath(
                        self.sender_side.remote_ip4, self.sender_side.sw_if_index
                    )
                ],
                table_id=VRF,
            ),
            VppIpRoute(
                self,
                DST6,
                128,
                [VppRoutePath(self.egress.remote_ip6, self.egress.sw_if_index)],
                table_id=VRF,
            ),
            VppIpRoute(
                self,
                SENDER6_NET,
                64,
                [
                    VppRoutePath(
                        self.sender_side.remote_ip6, self.sender_side.sw_if_index
                    )
                ],
                table_id=VRF,
            ),
        ]
        for route in self.routes:
            route.add_vpp_config()

        self.localsid = VppSRv6LocalSID(
            self,
            localsid=SID,
            behavior=SRv6LocalSIDBehaviors.SR_BEHAVIOR_DT46,
            nh_addr=0,
            end_psp=0,
            sw_if_index=VRF,
            fib_table=0,
        )
        self.localsid.add_vpp_config()

    def tearDown(self):
        if not self.vpp_dead:
            self.doCleanups()
            self.localsid.remove_vpp_config()
            for route in reversed(self.routes):
                route.remove_vpp_config()
            self.egress.set_l3_mtu(DEFAULT_MTU)
            for intf in (self.egress, self.sender_side):
                intf.unconfig_ip4()
                intf.unconfig_ip6()
                intf.set_table_ip4(0)
                intf.set_table_ip6(0)
                intf.admin_down()
            self.underlay.unconfig_ip6()
            self.underlay.admin_down()
            for table in self.tables:
                table.remove_vpp_config()
        super(TestIpIcmpErrorSource, self).tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show ip icmp-error source"))
        self.logger.info(self.vapi.cli("show errors"))

    def err_counter(self, node, name):
        return self.statistics.get_err_counter("/err/%s/%s" % (node, name))

    def icmp_error_sources(self, af=None):
        families = (
            [af]
            if af is not None
            else [ADDRESS_FAMILY.ADDRESS_IP4, ADDRESS_FAMILY.ADDRESS_IP6]
        )
        entries = []
        for family in families:
            entries.extend(self.vapi.ip_icmp_error_source_dump(af=family))
        return entries

    def payload(self, header_len):
        return UDP(sport=1234, dport=4321) / Raw(
            b"\x5a" * (PACKET_LEN - header_len - 8)
        )

    def inner4(self, src):
        return IP(src=src, dst=DST4, flags="DF") / self.payload(20)

    def inner6(self, src):
        return IPv6(src=src, dst=DST6) / self.payload(40)

    def expiring4(self, src):
        return IP(src=src, dst=DST4, ttl=1) / self.short_payload()

    def expiring6(self, src):
        return IPv6(src=src, dst=DST6, hlim=1) / self.short_payload()

    def short_payload(self):
        return UDP(sport=1234, dport=4321) / Raw(b"\x5a" * SHORT_PAYLOAD_LEN)

    def decapsulated(self, inner):
        return (
            Ether(src=self.underlay.remote_mac, dst=self.underlay.local_mac)
            / IPv6(src=self.underlay.remote_ip6, dst=SID)
            / inner
        )

    def on_sender_side(self, inner):
        return (
            Ether(src=self.sender_side.remote_mac, dst=self.sender_side.local_mac)
            / inner
        )

    def senders4(self, count):
        return ["161.248.40.%d" % (20 + i) for i in range(count)]

    def senders6(self, count):
        return ["2001:db8:40::%x" % (0x20 + i) for i in range(count)]

    def verify_frag_needed(self, rx, tx_inner, src):
        self.assertEqual(rx[IP].src, src)
        self.assertEqual(rx[IP].dst, tx_inner[IP].src)
        self.assertEqual(rx[ICMP].type, 3)
        self.assertEqual(rx[ICMP].code, 4)
        self.assertEqual(rx[ICMP].nexthopmtu, EGRESS_MTU)
        self.assertEqual(rx[IPerror].src, tx_inner[IP].src)
        self.assertEqual(rx[IPerror].dst, DST4)

    def verify_packet_too_big(self, rx, tx_inner, src):
        self.assertEqual(rx[IPv6].src, src)
        self.assertEqual(rx[IPv6].dst, tx_inner[IPv6].src)
        self.assertEqual(rx[ICMPv6PacketTooBig].mtu, EGRESS_MTU)
        self.assertEqual(rx[IPerror6].src, tx_inner[IPv6].src)
        self.assertEqual(rx[IPerror6].dst, DST6)

    def verify_time_exceeded4(self, rx, tx_inner, src):
        self.assertEqual(rx[IP].src, src)
        self.assertEqual(rx[IP].dst, tx_inner[IP].src)
        self.assertEqual(rx[ICMP].type, 11)
        self.assertEqual(rx[ICMP].code, 0)
        self.assertEqual(rx[IPerror].src, tx_inner[IP].src)
        self.assertEqual(rx[IPerror].dst, DST4)

    def verify_time_exceeded6(self, rx, tx_inner, src):
        self.assertEqual(rx[IPv6].src, src)
        self.assertEqual(rx[IPv6].dst, tx_inner[IPv6].src)
        self.assertEqual(rx[ICMPv6TimeExceeded].code, 0)
        self.assertEqual(rx[IPerror6].src, tx_inner[IPv6].src)
        self.assertEqual(rx[IPerror6].dst, DST6)

    def send_expect_dropped(self, pkts, node):
        before = self.err_counter(node, NO_SOURCE)
        self.send_and_assert_no_replies(self.underlay, pkts)
        self.sender_side.assert_nothing_captured(remark="ICMP error without source")
        self.assertEqual(self.err_counter(node, NO_SOURCE) - before, len(pkts))

    def test_ip4_dropped_without_source(self):
        """IPv4 ICMP error with no source is dropped and counted"""
        inners = [self.inner4(s) for s in self.senders4(3)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP4_NODE)

    def test_ip4_rx_address_outside_table_not_used(self):
        """IPv4 address of a port in another table is not used"""
        self.underlay.config_ip4()
        self.addCleanup(self.underlay.unconfig_ip4)
        inners = [self.inner4(s) for s in self.senders4(2)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP4_NODE)

    def test_ip4_table_source(self):
        """IPv4 frag needed uses the source of the table"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        inners = [self.inner4(s) for s in self.senders4(3)]
        before = self.err_counter(ICMP4_NODE, UNREACH_SENT4)
        rxs = self.send_and_expect(
            self.underlay, [self.decapsulated(i) for i in inners], self.sender_side
        )
        for rx, inner in zip(sorted(rxs, key=lambda p: p[IP].dst), inners):
            self.verify_frag_needed(rx, inner, SOURCE4)
        self.assertEqual(self.err_counter(ICMP4_NODE, UNREACH_SENT4) - before, 3)

    def test_ip4_table_source_over_rx_address(self):
        """IPv4 frag needed uses the source of the table, not the receiving port"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        inner = self.inner4(SENDER4)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_frag_needed(rx, inner, SOURCE4)

    def test_ip4_rx_address_without_source(self):
        """IPv4 frag needed uses the receiving port when the table has no source"""
        inner = self.inner4(SENDER4)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_frag_needed(rx, inner, self.sender_side.local_ip4)

    def test_ip4_dropped_again_after_delete(self):
        """IPv4 ICMP error is dropped again after the source is removed"""
        source = IcmpErrorSource(self, VRF, SOURCE4).add()
        source.remove()
        inners = [self.inner4(s) for s in self.senders4(2)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP4_NODE)

    def test_ip6_dropped_without_source(self):
        """IPv6 ICMP error with no source is dropped and counted"""
        inners = [self.inner6(s) for s in self.senders6(3)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP6_NODE)

    def test_ip6_table_source(self):
        """IPv6 packet too big uses the source of the table"""
        IcmpErrorSource(self, VRF, SOURCE6).add()
        inners = [self.inner6(s) for s in self.senders6(3)]
        before = self.err_counter(ICMP6_NODE, TOO_BIG_SENT6)
        rxs = self.send_and_expect(
            self.underlay, [self.decapsulated(i) for i in inners], self.sender_side
        )
        for rx, inner in zip(sorted(rxs, key=lambda p: p[IPv6].dst), inners):
            self.verify_packet_too_big(rx, inner, SOURCE6)
        self.assertEqual(self.err_counter(ICMP6_NODE, TOO_BIG_SENT6) - before, 3)

    def test_ip6_table_source_over_rx_address(self):
        """IPv6 packet too big uses the source of the table, not the receiving port"""
        IcmpErrorSource(self, VRF, SOURCE6).add()
        inner = self.inner6(SENDER6)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_packet_too_big(rx, inner, SOURCE6)

    def test_ip6_rx_address_without_source(self):
        """IPv6 packet too big uses the receiving port when the table has no source"""
        inner = self.inner6(SENDER6)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_packet_too_big(rx, inner, self.sender_side.local_ip6)

    def test_ip4_ttl_expired_uses_table_source(self):
        """IPv4 time exceeded after decap uses the source of the table"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        inners = [self.expiring4(s) for s in self.senders4(3)]
        before = self.err_counter(ICMP4_NODE, TTL_EXPIRE_SENT)
        rxs = self.send_and_expect(
            self.underlay, [self.decapsulated(i) for i in inners], self.sender_side
        )
        for rx, inner in zip(sorted(rxs, key=lambda p: p[IP].dst), inners):
            self.verify_time_exceeded4(rx, inner, SOURCE4)
        self.assertEqual(self.err_counter(ICMP4_NODE, TTL_EXPIRE_SENT) - before, 3)

    def test_ip4_ttl_expired_dropped_without_source(self):
        """IPv4 time exceeded after decap with no source is dropped"""
        inners = [self.expiring4(s) for s in self.senders4(2)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP4_NODE)

    def test_ip4_ttl_expired_table_source_over_rx_address(self):
        """IPv4 time exceeded uses the source of the table, not the receiving port"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        inner = self.expiring4(SENDER4)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_time_exceeded4(rx, inner, SOURCE4)

    def test_ip4_ttl_expired_rx_address_without_source(self):
        """IPv4 time exceeded uses the receiving port when the table has no source"""
        inner = self.expiring4(SENDER4)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_time_exceeded4(rx, inner, self.sender_side.local_ip4)

    def test_ip6_hop_limit_expired_uses_table_source(self):
        """IPv6 time exceeded after decap uses the source of the table"""
        IcmpErrorSource(self, VRF, SOURCE6).add()
        inners = [self.expiring6(s) for s in self.senders6(3)]
        before = self.err_counter(ICMP6_NODE, TTL_EXPIRE_SENT)
        rxs = self.send_and_expect(
            self.underlay, [self.decapsulated(i) for i in inners], self.sender_side
        )
        for rx, inner in zip(sorted(rxs, key=lambda p: p[IPv6].dst), inners):
            self.verify_time_exceeded6(rx, inner, SOURCE6)
        self.assertEqual(self.err_counter(ICMP6_NODE, TTL_EXPIRE_SENT) - before, 3)

    def test_ip6_hop_limit_expired_dropped_without_source(self):
        """IPv6 time exceeded after decap with no source is dropped"""
        inners = [self.expiring6(s) for s in self.senders6(2)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP6_NODE)

    def test_ip6_hop_limit_expired_table_source_over_rx_address(self):
        """IPv6 time exceeded uses the source of the table, not the receiving port"""
        IcmpErrorSource(self, VRF, SOURCE6).add()
        inner = self.expiring6(SENDER6)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_time_exceeded6(rx, inner, SOURCE6)

    def test_ip6_hop_limit_expired_rx_address_without_source(self):
        """IPv6 time exceeded uses the receiving port when the table has no source"""
        inner = self.expiring6(SENDER6)
        rx = self.send_and_expect(
            self.sender_side, [self.on_sender_side(inner)], self.sender_side
        )[0]
        self.verify_time_exceeded6(rx, inner, self.sender_side.local_ip6)

    def test_ip4_and_ip6_sources_are_separate(self):
        """An IPv4 source is not used for ICMPv6"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        inners = [self.inner6(s) for s in self.senders6(2)]
        self.send_expect_dropped([self.decapsulated(i) for i in inners], ICMP6_NODE)

    def test_dump(self):
        """Dump lists the sources of each family"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        IcmpErrorSource(self, VRF, SOURCE6).add()
        v4 = self.icmp_error_sources(ADDRESS_FAMILY.ADDRESS_IP4)
        v6 = self.icmp_error_sources(ADDRESS_FAMILY.ADDRESS_IP6)
        self.assertEqual([(e.table_id, str(e.address)) for e in v4], [(VRF, SOURCE4)])
        self.assertEqual([(e.table_id, str(e.address)) for e in v6], [(VRF, SOURCE6)])

    def test_add_replaces(self):
        """Adding a source again replaces the address"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        IcmpErrorSource(self, VRF, OTHER_SOURCE4).add()
        entries = self.icmp_error_sources(ADDRESS_FAMILY.ADDRESS_IP4)
        self.assertEqual(
            [(e.table_id, str(e.address)) for e in entries], [(VRF, OTHER_SOURCE4)]
        )
        inner = self.inner4(SENDER4)
        rx = self.send_and_expect(
            self.underlay, [self.decapsulated(inner)], self.sender_side
        )[0]
        self.verify_frag_needed(rx, inner, OTHER_SOURCE4)

    def test_add_to_missing_table_refused(self):
        """A source for a missing table is refused"""
        with self.vapi.assert_negative_api_retval():
            reply = self.vapi.ip_icmp_error_source_add_del(
                is_add=True, table_id=MISSING_VRF, address=SOURCE4
            )
        self.assertEqual(reply.retval, VNET_ERR_NO_SUCH_FIB)

    def test_invalid_addresses_refused(self):
        """Unspecified, multicast, broadcast and link-local sources are refused"""
        for address in (
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "ff02::1",
            "fe80::1",
        ):
            with self.vapi.assert_negative_api_retval():
                reply = self.vapi.ip_icmp_error_source_add_del(
                    is_add=True, table_id=VRF, address=address
                )
            self.assertEqual(
                reply.retval,
                VNET_ERR_INVALID_SRC_ADDRESS,
                address,
            )
        self.assertEqual(self.icmp_error_sources(), [])

    def test_delete_must_match(self):
        """Delete needs the same table, family and address"""
        IcmpErrorSource(self, VRF, SOURCE4).add()
        for table_id, address in ((VRF, OTHER_SOURCE4), (0, SOURCE4), (VRF, SOURCE6)):
            with self.vapi.assert_negative_api_retval():
                reply = self.vapi.ip_icmp_error_source_add_del(
                    is_add=False, table_id=table_id, address=address
                )
            self.assertEqual(reply.retval, VNET_ERR_NO_SUCH_ENTRY)
        self.assertEqual(len(self.icmp_error_sources()), 1)

    def test_table_kept_while_used(self):
        """A table with a source stays until the source is removed"""
        table = VppIpTable(self, MISSING_VRF).add_vpp_config()
        IcmpErrorSource(self, MISSING_VRF, SOURCE4).add()
        table.remove_vpp_config()
        entries = self.icmp_error_sources(ADDRESS_FAMILY.ADDRESS_IP4)
        self.assertEqual(
            [(e.table_id, str(e.address)) for e in entries], [(MISSING_VRF, SOURCE4)]
        )
        self.vapi.ip_icmp_error_source_add_del(
            is_add=False, table_id=MISSING_VRF, address=SOURCE4
        )
        self.assertNotIn("ipv4-VRF:%d" % MISSING_VRF, self.vapi.cli("show ip table"))

    def test_cli(self):
        """CLI sets, shows and removes sources"""
        self.vapi.cli("set ip icmp-error source %s table %d" % (SOURCE4, VRF))
        self.vapi.cli("set ip icmp-error source %s table %d" % (SOURCE6, VRF))
        shown = self.vapi.cli("show ip icmp-error source")
        self.assertIn("table %d %s" % (VRF, SOURCE4), shown)
        self.assertIn("table %d %s" % (VRF, SOURCE6), shown)
        self.vapi.cli("set ip icmp-error source del %s table %d" % (SOURCE4, VRF))
        self.vapi.cli("set ip icmp-error source del %s table %d" % (SOURCE6, VRF))
        self.assertEqual(self.icmp_error_sources(), [])
        reply = self.vapi.cli_return_response(
            "set ip icmp-error source %s table %d" % (SOURCE4, MISSING_VRF)
        )
        self.assertNotEqual(reply.retval, 0)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
