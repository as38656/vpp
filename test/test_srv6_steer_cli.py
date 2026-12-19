#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 AS38656
"""SRv6 steering CLI prefixes"""

import unittest

from asfframework import VppTestRunner
from framework import VppTestCase
from vpp_ip_route import VppIpTable
from vpp_papi_exceptions import CliFailedCommandError

BSID = "a3::9999:1"
SEGMENT = "a4::1"
VRF = 10


class TestSRv6SteerCli(VppTestCase):
    """SRv6 steering CLI prefixes"""

    @classmethod
    def setUpClass(cls):
        super(TestSRv6SteerCli, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestSRv6SteerCli, cls).tearDownClass()

    def setUp(self):
        super(TestSRv6SteerCli, self).setUp()
        self.tables = [
            VppIpTable(self, VRF).add_vpp_config(),
            VppIpTable(self, VRF, is_ip6=True).add_vpp_config(),
        ]
        self.vapi.cli("sr policy add bsid %s next %s encap" % (BSID, SEGMENT))

    def tearDown(self):
        if not self.vpp_dead:
            self.doCleanups()
            self.vapi.cli("sr policy del bsid %s" % BSID)
            for table in self.tables:
                table.remove_vpp_config()
        super(TestSRv6SteerCli, self).tearDown()

    def show_commands_at_teardown(self):
        self.logger.info(self.vapi.cli("show sr steering-policies"))

    def steer(self, prefix):
        self.vapi.cli("sr steer l3 %s via bsid %s fib-table %d" % (prefix, BSID, VRF))
        self.addCleanup(
            self.vapi.cli,
            "sr steer del l3 %s via bsid %s fib-table %d" % (prefix, BSID, VRF),
        )

    def steered(self):
        lines = self.vapi.cli("show sr steering-policies").splitlines()
        return [line.split()[1] for line in lines if line.startswith("L3 ")]

    def fib_has(self, prefix, is_ip6):
        show = "show ip6 fib table %d %s" if is_ip6 else "show ip fib table %d %s"
        first = self.vapi.cli(show % (VRF, prefix)).splitlines()[1]
        return first.startswith(prefix + " ")

    def test_ip4_prefix_kept(self):
        """IPv4 prefix that is already clean is kept as it is"""
        self.steer("161.248.40.16/28")
        self.assertEqual(self.steered(), ["161.248.40.16/28"])
        self.assertTrue(self.fib_has("161.248.40.16/28", is_ip6=False))

    def test_ip4_host_bits_cleared(self):
        """IPv4 host bits are cleared from the network end of the address"""
        self.steer("10.1.2.3/24")
        self.assertEqual(self.steered(), ["10.1.2.0/24"])
        self.assertTrue(self.fib_has("10.1.2.0/24", is_ip6=False))

    def test_ip4_host_route(self):
        """IPv4 /32 keeps the whole address"""
        self.steer("10.9.8.7/32")
        self.assertEqual(self.steered(), ["10.9.8.7/32"])

    def test_ip6_host_bits_cleared(self):
        """IPv6 host bits are cleared"""
        self.steer("2001:db8:1:2::5/64")
        self.assertEqual(self.steered(), ["2001:db8:1:2::/64"])
        self.assertTrue(self.fib_has("2001:db8:1:2::/64", is_ip6=True))

    def test_too_long_prefix_refused(self):
        """Prefix lengths longer than the address are refused"""
        for prefix in ("10.0.0.0/33", "2001:db8::/129"):
            with self.assertRaises(CliFailedCommandError):
                self.vapi.cli(
                    "sr steer l3 %s via bsid %s fib-table %d" % (prefix, BSID, VRF)
                )
        self.assertEqual(self.steered(), [])


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
