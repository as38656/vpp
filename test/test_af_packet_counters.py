#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 AS38656
"""Receive counters of af_packet interfaces"""

import re
import socket
import subprocess
import unittest

from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from asfframework import VppTestRunner
from framework import VppTestCase
from vpp_sub_interface import VppDot1QSubint

VPP_SIDE = "vppaf0"
LINUX_SIDE = "vppaf0p"
N_PACKETS = 17


def run(*cmd):
    subprocess.run(cmd, check=True)


class TestAfPacketCounters(VppTestCase):
    """af_packet receive counters"""

    @classmethod
    def setUpClass(cls):
        super(TestAfPacketCounters, cls).setUpClass()
        cls.create_pg_interfaces(range(1))

    def setUp(self):
        super(TestAfPacketCounters, self).setUp()
        subprocess.run(["ip", "link", "del", VPP_SIDE], stderr=subprocess.DEVNULL)
        run("ip", "link", "add", VPP_SIDE, "type", "veth", "peer", "name", LINUX_SIDE)
        self.addCleanup(subprocess.run, ["ip", "link", "del", VPP_SIDE])
        for name in (VPP_SIDE, LINUX_SIDE):
            run("sysctl", "-qw", "net.ipv6.conf.%s.disable_ipv6=1" % name)
            run("ip", "link", "set", name, "up")

        # A sub-interface takes a software index but no hardware index, so the
        # hardware and software indexes of the af_packet interface differ.
        self.subif = VppDot1QSubint(self, self.pg0, 100)
        self.addCleanup(self.subif.remove_vpp_config)
        self.vapi.cli("create host-interface name %s" % VPP_SIDE)
        self.addCleanup(self.vapi.cli, "delete host-interface name %s" % VPP_SIDE)
        self.vapi.cli("set interface state host-%s up" % VPP_SIDE)
        self.af_sw_if_index = self.sw_if_index_of("host-%s" % VPP_SIDE)
        self.af_hw_if_index = self.hw_if_index_of("host-%s" % VPP_SIDE)

    def sw_if_index_of(self, name):
        for intf in self.vapi.sw_interface_dump(
            name_filter_valid=True, name_filter=name
        ):
            if intf.interface_name == name:
                return intf.sw_if_index
        raise ValueError("no interface %s" % name)

    def hw_if_index_of(self, name):
        out = self.vapi.cli("show hardware-interfaces brief %s" % name)
        m = re.search(r"^%s\s+(\d+)\s" % re.escape(name), out, re.M)
        if m is None:
            raise ValueError("no hardware interface %s in %r" % (name, out))
        return int(m.group(1))

    def rx_packets(self, sw_if_index):
        return self.statistics["/if/rx"][:, sw_if_index].sum_packets()

    def send_from_linux(self, count):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind((LINUX_SIDE, 0))
        frame = bytes(
            Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:00:01")
            / IP(src="192.0.2.1", dst="192.0.2.2")
            / UDP(sport=1234, dport=4321)
            / Raw(b"\x5a" * 64)
        )
        for _ in range(count):
            s.send(frame)
        s.close()

    def test_rx_counted_on_the_af_packet_interface(self):
        """Received packets are counted on the af_packet interface only"""
        self.assertNotEqual(self.af_hw_if_index, self.af_sw_if_index)
        other = self.af_hw_if_index
        af_before = self.rx_packets(self.af_sw_if_index)
        other_before = self.rx_packets(other)

        self.send_from_linux(N_PACKETS)
        for _ in range(20):
            if self.rx_packets(self.af_sw_if_index) - af_before >= N_PACKETS:
                break
            self.sleep(0.1)

        self.assertGreaterEqual(
            self.rx_packets(self.af_sw_if_index) - af_before, N_PACKETS
        )
        self.assertEqual(self.rx_packets(other) - other_before, 0)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
