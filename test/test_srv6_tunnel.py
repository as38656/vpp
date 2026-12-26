#!/usr/bin/env python3
"""IP tunnels whose underlay is carried by SRv6"""

import unittest
from re import search

from scapy.contrib.wireguard import Wireguard, WireguardTransport
from scapy.layers.inet import IP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrSegmentRouting
from scapy.layers.l2 import GRE, Ether
from scapy.packet import Raw

from asfframework import VppTestRunner, tag_run_solo
from config import config
from framework import VppTestCase
from test_wireguard import VppWgInterface, VppWgPeer
from vpp_gre_interface import VppGreInterface
from vpp_ip_route import VppIpRoute, VppIpTable, VppRoutePath
from vpp_ipip_tun_interface import VppIpIpTunInterface
from vpp_papi import VppEnum
from vpp_srv6 import (
    SRv6LocalSIDBehaviors,
    SRv6PolicySteeringTypes,
    SRv6PolicyType,
    VppSRv6LocalSID,
    VppSRv6PolicyV2,
    VppSRv6Steering,
)

N_PKTS = 5


class SRv6UnderlayBase(VppTestCase):
    """pg0 is the SRv6 core, pg1 and pg2 are ports of two VRFs"""

    underlay_table = 10
    overlay_table = 20
    local_sid = "a3::c4"
    remote_sid = "a4::c4"
    bsid = "a5::1"
    endpoint4 = "10.99.0.2"
    endpoint6 = "2001:db8:99::2"
    inner4 = "10.11.3.2"
    inner6 = "2001:db8:11::2"

    def setUp(self):
        super().setUp()
        self.create_pg_interfaces(range(3))

        VppIpTable(self, 30, is_ip6=1).add_vpp_config()
        for table_id in (self.underlay_table, self.overlay_table):
            VppIpTable(self, table_id).add_vpp_config()
            VppIpTable(self, table_id, is_ip6=1).add_vpp_config()
            self.assertNotEqual(
                self.fib_index(table_id, False), self.fib_index(table_id, True)
            )

        for i, table_id in zip(
            self.pg_interfaces, (0, self.underlay_table, self.overlay_table)
        ):
            i.set_table_ip4(table_id)
            i.set_table_ip6(table_id)
            i.admin_up()
            i.config_ip4()
            i.config_ip6()
            i.resolve_arp()
            i.resolve_ndp()

        VppIpRoute(
            self,
            self.remote_sid,
            64,
            [VppRoutePath(self.pg0.remote_ip6, self.pg0.sw_if_index)],
        ).add_vpp_config()

        self.sr_objects = []
        self.tunnels = []
        localsid = VppSRv6LocalSID(
            self,
            localsid=self.local_sid,
            behavior=SRv6LocalSIDBehaviors.SR_BEHAVIOR_DT46,
            nh_addr=0,
            end_psp=0,
            sw_if_index=self.underlay_table,
            fib_table=0,
        )
        localsid.add_vpp_config()
        self.sr_objects.append(localsid)

        policy = VppSRv6PolicyV2(
            self,
            bsid=self.bsid,
            is_encap=1,
            sr_type=SRv6PolicyType.SR_POLICY_TYPE_DEFAULT,
            weight=1,
            fib_table=0,
            source=self.local_sid,
            encap_src=self.local_sid,
        )
        policy.add_vpp_config(segments=[self.remote_sid])
        self.sr_objects.append(policy)

        self.steering4 = self.add_steering(
            "10.99.0.0", 24, SRv6PolicySteeringTypes.SR_STEER_IPV4
        )
        self.steering6 = self.add_steering(
            "2001:db8:99::", 64, SRv6PolicySteeringTypes.SR_STEER_IPV6
        )

    def tearDown(self):
        for o in reversed(self.sr_objects):
            o.remove_vpp_config()
        for i in self.tunnels + self.pg_interfaces:
            i.unconfig_ip4()
            i.unconfig_ip6()
            i.set_table_ip4(0)
            i.set_table_ip6(0)
            i.admin_down()
        super().tearDown()

    def add_steering(self, prefix, length, traffic_type):
        steering = VppSRv6Steering(
            self,
            bsid=self.bsid,
            prefix=prefix,
            mask_width=length,
            traffic_type=traffic_type,
            sr_policy_index=0,
            table_id=self.underlay_table,
            sw_if_index=0,
        )
        steering.add_vpp_config()
        self.sr_objects.append(steering)
        return steering

    def remove_steering(self, steering):
        steering.remove_vpp_config()
        self.sr_objects.remove(steering)

    def fib_index(self, table_id, is_ip6):
        out = self.vapi.cli(
            f"show {'ip6' if is_ip6 else 'ip'} fib table {table_id} summary"
        )
        return int(search(r"fib_index:(\d+)", out).group(1))

    def underlay_addresses(self, outer6):
        if outer6:
            return self.pg1.local_ip6, self.endpoint6
        return self.pg1.local_ip4, self.endpoint4

    def outer_header(self, outer6):
        local, endpoint = self.underlay_addresses(outer6)
        return (IPv6 if outer6 else IP)(src=endpoint, dst=local)

    def srv6_encap(self, p):
        return (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IPv6(src=self.remote_sid, dst=self.local_sid)
            / p
        )

    def srv6_decap(self, rx):
        self.assertEqual(rx[IPv6].src, self.local_sid)
        self.assertEqual(rx[IPv6].dst, self.remote_sid)
        if rx.haslayer(IPv6ExtHdrSegmentRouting):
            return rx[IPv6ExtHdrSegmentRouting].payload
        return rx[IPv6].payload

    def bind_overlay(self, tunnel, table_id):
        self.tunnels.append(tunnel)
        tunnel.set_table_ip4(table_id)
        tunnel.set_table_ip6(table_id)
        tunnel.admin_up()
        tunnel.config_ip4()
        tunnel.config_ip6()
        for prefix, length, nh in (
            ("10.11.3.0", 24, "10.11.3.1"),
            ("2001:db8:11::", 64, "2001:db8:11::1"),
        ):
            VppIpRoute(
                self,
                prefix,
                length,
                [VppRoutePath(nh, tunnel.sw_if_index)],
                table_id=table_id,
            ).add_vpp_config()

    def verify_from_tunnel(self, mk_outer, itf, inner6):
        L3 = IPv6 if inner6 else IP
        dst = itf.remote_ip6 if inner6 else itf.remote_ip4
        src = self.inner6 if inner6 else self.inner4
        inner = [
            L3(src=src, dst=dst) / UDP(sport=1000 + i, dport=2000) / Raw(b"\xa5" * 64)
            for i in range(N_PKTS)
        ]
        rxs = self.send_and_expect(
            self.pg0, [self.srv6_encap(mk_outer(p)) for p in inner], itf
        )
        for i, rx in enumerate(rxs):
            self.assertEqual(rx[L3].src, src)
            self.assertEqual(rx[L3].dst, dst)
            self.assertEqual(rx[UDP].sport, 1000 + i)

    def verify_to_tunnel(self, parse_outer, itf, inner6):
        L3 = IPv6 if inner6 else IP
        dst = self.inner6 if inner6 else self.inner4
        src = itf.remote_ip6 if inner6 else itf.remote_ip4
        p = (
            Ether(src=itf.remote_mac, dst=itf.local_mac)
            / L3(src=src, dst=dst)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xa5" * 64)
        )
        for rx in self.send_and_expect(itf, [p] * N_PKTS, self.pg0):
            inner = parse_outer(self.srv6_decap(rx))
            self.assertEqual(inner[L3].src, src)
            self.assertEqual(inner[L3].dst, dst)


class SRv6TunnelTests:
    """Tests shared by all the tunnel types"""

    def _test_tunnel(self, outer6, overlay_table=None):
        if overlay_table is None:
            overlay_table = self.underlay_table
        itf = self.pg2 if overlay_table == self.overlay_table else self.pg1
        mk_outer, parse_outer = self.setup_tunnel(outer6, overlay_table)
        for inner6 in (outer6, not outer6):
            with self.subTest(inner="ip6" if inner6 else "ip4"):
                self.verify_from_tunnel(mk_outer, itf, inner6)
                self.verify_to_tunnel(parse_outer, itf, inner6)

    def test_underlay_v4(self):
        """IPv4 and IPv6 in a tunnel over IPv4 over SRv6"""
        self._test_tunnel(outer6=False)

    def test_underlay_v6(self):
        """IPv4 and IPv6 in a tunnel over IPv6 over SRv6"""
        self._test_tunnel(outer6=True)

    def test_underlay_v4_other_overlay(self):
        """Tunnel over IPv4 over SRv6 with the overlay in another table"""
        self._test_tunnel(outer6=False, overlay_table=self.overlay_table)

    def test_underlay_v6_other_overlay(self):
        """Tunnel over IPv6 over SRv6 with the overlay in another table"""
        self._test_tunnel(outer6=True, overlay_table=self.overlay_table)


@unittest.skipIf("gre" in config.excluded_plugins, "Exclude GRE plugin tests")
class TestSRv6Gre(SRv6TunnelTests, SRv6UnderlayBase):
    """GRE over SRv6 Test Case"""

    def setup_tunnel(self, outer6, overlay_table):
        tunnel = VppGreInterface(
            self,
            *self.underlay_addresses(outer6),
            outer_table_id=self.underlay_table,
        ).add_vpp_config()
        self.bind_overlay(tunnel, overlay_table)
        return (
            lambda p: self.outer_header(outer6) / GRE() / p,
            lambda p: p[GRE].payload,
        )


@unittest.skipIf("ipip" in config.excluded_plugins, "Exclude IPIP plugin tests")
class TestSRv6Ipip(SRv6TunnelTests, SRv6UnderlayBase):
    """IPIP over SRv6 Test Case"""

    def setup_tunnel(self, outer6, overlay_table):
        tunnel = VppIpIpTunInterface(
            self,
            self.pg1,
            *self.underlay_addresses(outer6),
            table_id=self.underlay_table,
        ).add_vpp_config()
        self.bind_overlay(tunnel, overlay_table)
        return (
            lambda p: self.outer_header(outer6) / p,
            lambda p: p.payload,
        )


class SRv6WireguardBase(SRv6UnderlayBase):
    port = 12323

    def add_peer(self, outer6, overlay_table):
        local, endpoint = self.underlay_addresses(outer6)
        wg = VppWgInterface(self, local, self.port).add_vpp_config()
        self.pg_enable_capture(self.pg_interfaces)
        self.pg_start()
        peer = VppWgPeer(
            self,
            wg,
            endpoint,
            self.port + 1,
            ["10.11.3.0/24", "2001:db8:11::/64"],
            table_id=self.underlay_table,
        ).add_vpp_config()
        self.bind_overlay(wg, overlay_table)
        return peer

    def mk_response(self, peer, outer6):
        rx = self.pg0.get_capture(1, timeout=2)[0]
        init = Ether() / self.srv6_decap(rx)
        return peer.consume_init(init, self.pg0, is_ip6=outer6)[Ether].payload

    def handshake(self, peer, outer6):
        resp = self.srv6_encap(self.mk_response(peer, outer6))
        rx = self.send_and_expect(self.pg0, [resp], self.pg0)[0]
        keepalive = peer.decrypt_transport(Ether() / self.srv6_decap(rx), outer6)
        self.assertEqual(0, len(keepalive))


@unittest.skipIf(
    "wireguard" in config.excluded_plugins, "Exclude Wireguard plugin tests"
)
@tag_run_solo
class TestSRv6Wireguard(SRv6TunnelTests, SRv6WireguardBase):
    """Wireguard over SRv6 Test Case"""

    def setup_tunnel(self, outer6, overlay_table):
        peer = self.add_peer(outer6, overlay_table)
        self.handshake(peer, outer6)
        self.counter = 0

        def mk_outer(p):
            data = Wireguard(message_type=4, reserved_zero=0) / WireguardTransport(
                receiver_index=peer.sender,
                counter=self.counter,
                encrypted_encapsulated_packet=peer.encrypt_transport(p),
            )
            self.counter += 1
            return (
                self.outer_header(outer6)
                / UDP(sport=peer.port, dport=peer.itf.port)
                / data
            )

        def parse_outer(p):
            inner = peer.decrypt_transport(Ether() / p, outer6)
            return (IPv6 if inner[0] >> 4 == 6 else IP)(inner)

        return mk_outer, parse_outer


class TestSRv6WireguardAsync(TestSRv6Wireguard):
    """Wireguard over SRv6 in async mode Test Case"""

    def setUp(self):
        super().setUp()
        self.vapi.wg_set_async_mode(async_enable=True)

    def tearDown(self):
        self.vapi.wg_set_async_mode(async_enable=False)
        super().tearDown()


class TestSRv6WireguardWorkers(TestSRv6Wireguard):
    """Wireguard over SRv6 in multi worker setup Test Case"""

    vpp_worker_count = 2


@unittest.skipIf(
    "wireguard" in config.excluded_plugins or "urpf" in config.excluded_plugins,
    "Exclude Wireguard and uRPF plugin tests",
)
@tag_run_solo
class TestSRv6TunnelSource(SRv6WireguardBase):
    """Source check of a tunnel endpoint behind SRv6 Test Case"""

    def test_accept_v4(self):
        """The IPv4 endpoint is accepted through SRv6"""
        self.handshake(self.add_peer(False, self.underlay_table), outer6=False)

    def test_accept_v6(self):
        """The IPv6 endpoint is accepted through SRv6"""
        self.handshake(self.add_peer(True, self.underlay_table), outer6=True)

    def set_urpf(self, itf, outer6, mode):
        af = VppEnum.vl_api_address_family_t
        self.vapi.urpf_update(
            is_input=True,
            mode=mode,
            af=af.ADDRESS_IP6 if outer6 else af.ADDRESS_IP4,
            sw_if_index=itf.sw_if_index,
        )

    def source_miss(self, outer6):
        name = "ip6-input" if outer6 else "ip4-local"
        return self.statistics.get_err_counter(f"/err/{name}/src_lookup_miss")

    def mk_transit(self, outer6):
        L3 = IPv6 if outer6 else IP
        src = self.endpoint6 if outer6 else self.endpoint4
        dst = self.pg1.remote_ip6 if outer6 else self.pg1.remote_ip4
        return (
            Ether(src=self.pg1.remote_mac, dst=self.pg1.local_mac)
            / L3(src=src, dst=dst)
            / UDP(sport=1000, dport=2000)
            / Raw(b"\xa5" * 64)
        )

    def _test_strict(self, outer6):
        modes = VppEnum.vl_api_urpf_mode_t
        self.add_peer(outer6, self.underlay_table)
        self.pg0.get_capture(1, timeout=2)
        spoofed = [self.mk_transit(outer6)] * N_PKTS

        self.send_and_expect(self.pg1, spoofed, self.pg1)
        self.set_urpf(self.pg1, outer6, modes.URPF_API_MODE_STRICT)
        self.send_and_assert_no_replies(self.pg1, spoofed)
        ip = "ip6" if outer6 else "ip4"
        self.assert_error_counter_equal(f"/err/{ip}-rx-urpf-strict/uRPF Drop", N_PKTS)
        self.set_urpf(self.pg1, outer6, modes.URPF_API_MODE_OFF)

    def test_strict_v4(self):
        """The IPv4 endpoint is refused as a source on another port"""
        self._test_strict(outer6=False)

    def test_strict_v6(self):
        """The IPv6 endpoint is refused as a source on another port"""
        self._test_strict(outer6=True)

    def _test_no_route(self, outer6):
        peer = self.add_peer(outer6, self.underlay_table)
        resp = self.srv6_encap(self.mk_response(peer, outer6))
        self.remove_steering(self.steering6 if outer6 else self.steering4)

        base = self.source_miss(outer6)
        self.send_and_assert_no_replies(self.pg0, [resp])
        self.assertEqual(base + 1, self.source_miss(outer6))

    def test_no_route_v4(self):
        """The IPv4 endpoint is refused once its SRv6 route is gone"""
        self._test_no_route(outer6=False)

    def test_no_route_v6(self):
        """The IPv6 endpoint is refused once its SRv6 route is gone"""
        self._test_no_route(outer6=True)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
