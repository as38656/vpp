/*
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 AS38656
 */

#ifndef included_ip_icmp_error_source_h
#define included_ip_icmp_error_source_h

#include <vlib/vlib.h>
#include <vnet/buffer.h>
#include <vnet/ip/ip_types.h>
#include <vnet/fib/fib_source.h>
#include <vppinfra/bitmap.h>

typedef struct ip_icmp_error_source_main_t_
{
  ip46_address_t *addresses[N_AF];
  uword *configured[N_AF];
  fib_source_t fib_source;
} ip_icmp_error_source_main_t;

extern ip_icmp_error_source_main_t ip_icmp_error_source_main;

typedef walk_rc_t (*ip_icmp_error_source_walk_cb_t) (u32 table_id, const ip_address_t *address,
						     void *ctx);

extern int ip_icmp_error_source_add (u32 table_id, const ip_address_t *address);
extern int ip_icmp_error_source_del (u32 table_id, const ip_address_t *address);
extern void ip_icmp_error_source_walk (ip_address_family_t af, ip_icmp_error_source_walk_cb_t cb,
				       void *ctx);

extern bool ip4_icmp_error_source_select (u32 rx_sw_if_index, u32 fib_index,
					  const ip4_address_t *dst, ip4_address_t *src);
extern bool ip6_icmp_error_source_select (u32 rx_sw_if_index, u32 fib_index,
					  const ip6_address_t *dst, ip6_address_t *src);

static_always_inline const ip46_address_t *
ip_icmp_error_source_get (ip_address_family_t af, u32 fib_index)
{
  ip_icmp_error_source_main_t *iesm = &ip_icmp_error_source_main;

  if (!clib_bitmap_get (iesm->configured[af], fib_index))
    return NULL;
  return vec_elt_at_index (iesm->addresses[af], fib_index);
}

static_always_inline u32
ip_icmp_error_fib_index (const u32 *fib_index_by_sw_if_index, const vlib_buffer_t *b)
{
  u32 tx = vnet_buffer (b)->sw_if_index[VLIB_TX];

  if (tx != (u32) ~0)
    return tx;
  return vec_elt (fib_index_by_sw_if_index, vnet_buffer (b)->sw_if_index[VLIB_RX]);
}

#endif
