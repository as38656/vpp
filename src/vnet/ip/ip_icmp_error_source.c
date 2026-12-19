/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 AS38656
 */

#include <vnet/ip/ip_icmp_error_source.h>
#include <vnet/ip/ip_sas.h>
#include <vnet/ip/ip4_packet.h>
#include <vnet/ip/ip6_packet.h>
#include <vnet/fib/fib_table.h>
#include <vnet/fib/ip4_fib.h>
#include <vnet/fib/ip6_fib.h>
#include <vnet/api_errno.h>

ip_icmp_error_source_main_t ip_icmp_error_source_main;

static bool
ip_icmp_error_source_is_valid (const ip_address_t *address)
{
  if (ip_addr_version (address) == AF_IP4)
    {
      const ip4_address_t *a = &ip_addr_v4 (address);

      return !(a->as_u32 == 0 || ip4_address_is_multicast (a) ||
	       ip4_address_is_global_broadcast (a));
    }

  const ip6_address_t *a = &ip_addr_v6 (address);

  return !(ip6_address_is_zero (a) || ip6_address_is_multicast (a) ||
	   ip6_address_is_link_local_unicast (a));
}

static void
ip_icmp_error_source_store (ip46_address_t *slot, const ip_address_t *address)
{
  ip46_address_reset (slot);
  if (ip_addr_version (address) == AF_IP4)
    ip46_address_set_ip4 (slot, &ip_addr_v4 (address));
  else
    ip46_address_set_ip6 (slot, &ip_addr_v6 (address));
}

static bool
ip_icmp_error_source_matches (const ip46_address_t *configured, const ip_address_t *address)
{
  if (ip_addr_version (address) == AF_IP4)
    return ip46_address_is_equal_v4 (configured, &ip_addr_v4 (address));
  return ip46_address_is_equal_v6 (configured, &ip_addr_v6 (address));
}

static u32
ip_icmp_error_source_find (ip_address_family_t af, u32 table_id)
{
  return fib_table_find (ip_address_family_to_fib_proto (af), table_id);
}

int
ip_icmp_error_source_add (u32 table_id, const ip_address_t *address)
{
  ip_icmp_error_source_main_t *iesm = &ip_icmp_error_source_main;
  ip_address_family_t af = ip_addr_version (address);
  u32 fib_index;

  if (!ip_icmp_error_source_is_valid (address))
    return VNET_API_ERROR_INVALID_SRC_ADDRESS;

  fib_index = ip_icmp_error_source_find (af, table_id);
  if (fib_index == (u32) ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  if (!clib_bitmap_get (iesm->configured[af], fib_index))
    {
      fib_table_lock (fib_index, ip_address_family_to_fib_proto (af), iesm->fib_source);
      iesm->configured[af] = clib_bitmap_set (iesm->configured[af], fib_index, 1);
    }

  vec_validate (iesm->addresses[af], fib_index);
  ip_icmp_error_source_store (&iesm->addresses[af][fib_index], address);
  return 0;
}

int
ip_icmp_error_source_del (u32 table_id, const ip_address_t *address)
{
  ip_icmp_error_source_main_t *iesm = &ip_icmp_error_source_main;
  ip_address_family_t af = ip_addr_version (address);
  const ip46_address_t *configured;
  u32 fib_index;

  fib_index = ip_icmp_error_source_find (af, table_id);
  if (fib_index == (u32) ~0)
    return VNET_API_ERROR_NO_SUCH_FIB;

  configured = ip_icmp_error_source_get (af, fib_index);
  if (configured == NULL || !ip_icmp_error_source_matches (configured, address))
    return VNET_API_ERROR_NO_SUCH_ENTRY;

  iesm->configured[af] = clib_bitmap_set (iesm->configured[af], fib_index, 0);
  ip46_address_reset (&iesm->addresses[af][fib_index]);
  fib_table_unlock (fib_index, ip_address_family_to_fib_proto (af), iesm->fib_source);
  return 0;
}

void
ip_icmp_error_source_walk (ip_address_family_t af, ip_icmp_error_source_walk_cb_t cb, void *ctx)
{
  ip_icmp_error_source_main_t *iesm = &ip_icmp_error_source_main;
  fib_protocol_t fproto = ip_address_family_to_fib_proto (af);
  u32 fib_index;

  clib_bitmap_foreach (fib_index, iesm->configured[af])
    {
      ip_address_t address;

      ip_address_from_46 (&iesm->addresses[af][fib_index], fproto, &address);
      if (cb (fib_table_get_table_id (fib_index, fproto), &address, ctx) == WALK_STOP)
	return;
    }
}

bool
ip4_icmp_error_source_select (u32 rx_sw_if_index, u32 fib_index, const ip4_address_t *dst,
			      ip4_address_t *src)
{
  const ip46_address_t *configured;

  if (ip4_fib_table_get_index_for_sw_if_index (rx_sw_if_index) == fib_index &&
      ip4_sas_by_sw_if_index (rx_sw_if_index, dst, src))
    return true;

  configured = ip_icmp_error_source_get (AF_IP4, fib_index);
  if (configured == NULL)
    return false;

  src->as_u32 = configured->ip4.as_u32;
  return true;
}

bool
ip6_icmp_error_source_select (u32 rx_sw_if_index, u32 fib_index, const ip6_address_t *dst,
			      ip6_address_t *src)
{
  const ip46_address_t *configured;

  if (ip6_address_is_link_local_unicast (dst))
    return ip6_sas_by_sw_if_index (rx_sw_if_index, dst, src);

  if (ip6_fib_table_get_index_for_sw_if_index (rx_sw_if_index) == fib_index &&
      ip6_sas_by_sw_if_index (rx_sw_if_index, dst, src))
    return true;

  configured = ip_icmp_error_source_get (AF_IP6, fib_index);
  if (configured == NULL)
    return false;

  ip6_address_copy (src, &configured->ip6);
  return true;
}

static clib_error_t *
ip_icmp_error_source_init (vlib_main_t *vm)
{
  ip_icmp_error_source_main.fib_source =
    fib_source_allocate ("icmp-error-source", FIB_SOURCE_PRIORITY_LOW, FIB_SOURCE_BH_SIMPLE);
  return NULL;
}

VLIB_INIT_FUNCTION (ip_icmp_error_source_init);

static clib_error_t *
set_ip_icmp_error_source_command_fn (vlib_main_t *vm, unformat_input_t *input,
				     vlib_cli_command_t *cmd)
{
  ip_address_t address;
  bool is_add = true, have_address = false, have_table = false;
  u32 table_id = 0;
  int rv;

  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "del"))
	is_add = false;
      else if (unformat (input, "table %u", &table_id))
	have_table = true;
      else if (unformat (input, "%U", unformat_ip_address, &address))
	have_address = true;
      else
	return clib_error_return (0, "unknown input '%U'", format_unformat_error, input);
    }

  if (!have_address)
    return clib_error_return (0, "an address is required");
  if (!have_table)
    return clib_error_return (0, "a table is required");

  rv = is_add ? ip_icmp_error_source_add (table_id, &address) :
		ip_icmp_error_source_del (table_id, &address);
  if (rv != 0)
    return clib_error_return (0, "%U", format_vnet_api_errno, rv);
  return NULL;
}

VLIB_CLI_COMMAND (set_ip_icmp_error_source_command, static) = {
  .path = "set ip icmp-error source",
  .short_help = "set ip icmp-error source [del] <address> table <table-id>",
  .function = set_ip_icmp_error_source_command_fn,
};

static walk_rc_t
show_ip_icmp_error_source_one (u32 table_id, const ip_address_t *address, void *ctx)
{
  vlib_main_t *vm = ctx;

  vlib_cli_output (vm, "%s table %u %U", ip_addr_version (address) == AF_IP4 ? "ipv4" : "ipv6",
		   table_id, format_ip_address, address);
  return WALK_CONTINUE;
}

static clib_error_t *
show_ip_icmp_error_source_command_fn (vlib_main_t *vm, unformat_input_t *input,
				      vlib_cli_command_t *cmd)
{
  ip_address_family_t af;

  FOR_EACH_IP_ADDRESS_FAMILY (af)
  ip_icmp_error_source_walk (af, show_ip_icmp_error_source_one, vm);
  return NULL;
}

VLIB_CLI_COMMAND (show_ip_icmp_error_source_command, static) = {
  .path = "show ip icmp-error source",
  .short_help = "show ip icmp-error source",
  .function = show_ip_icmp_error_source_command_fn,
};
