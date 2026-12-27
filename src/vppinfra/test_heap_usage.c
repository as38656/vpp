/* SPDX-License-Identifier: Apache-2.0
 * Copyright(c) 2026 AS38656
 */

#include <vppinfra/dlmalloc.c>
#include <vppinfra/time.h>
#include <vppinfra/random.h>

typedef struct
{
  size_t total;
  size_t free;
  size_t free_chunks;
} heap_walk_t;

static heap_walk_t
walk_heap (mstate m)
{
  heap_walk_t w = {
    .total = m->topsize + TOP_FOOT_SIZE,
    .free = m->topsize + TOP_FOOT_SIZE,
    .free_chunks = 1,
  };

  for (msegmentptr s = &m->seg; s != 0; s = s->next)
    for (mchunkptr q = align_as_chunk (s->base);
	 segment_holds (s, q) && q != m->top && q->head != FENCEPOST_HEAD;
	 q = next_chunk (q))
      {
	w.total += chunksize (q);
	if (is_inuse (q))
	  continue;
	w.free += chunksize (q);
	w.free_chunks++;
      }
  return w;
}

static int
check_usage (mspace msp, int step)
{
  mstate m = (mstate) msp;
  heap_walk_t w = walk_heap (m);
  struct dlmallinfo mi = mspace_mallinfo (msp);

  if (mi.arena == w.total && mi.fordblks == w.free &&
      mi.ordblks == w.free_chunks && mi.uordblks == m->footprint - w.free &&
      mi.hblkhd == m->footprint - w.total && mi.keepcost == m->topsize)
    return 0;

  printf ("step %d: total %zu, expected %zu; free %zu, expected %zu; "
	  "free chunks %zu, expected %zu\n",
	  step, mi.arena, w.total, mi.fordblks, w.free, mi.ordblks,
	  w.free_chunks);
  return 1;
}

static size_t
random_size (u32 *seed)
{
  u32 kind = random_u32 (seed) % 16;

  if (kind == 0)
    return 1 + random_u32 (seed) % (256 << 10);
  if (kind < 4)
    return 1 + random_u32 (seed) % (4 << 10);
  return 1 + random_u32 (seed) % 256;
}

static int
test_usage_matches_walk (size_t heap_size, int n_steps)
{
  enum
  {
    N_SLOTS = 4096
  };
  static void *slots[N_SLOTS];
  u32 seed = 0xdeaddabe;
  mspace msp = create_mspace (heap_size, 1);

  mspace_disable_expand (msp);
  if (check_usage (msp, -1))
    return 1;

  for (int step = 0; step < n_steps; step++)
    {
      void **slot = slots + random_u32 (&seed) % N_SLOTS;
      size_t size = random_size (&seed);

      if (*slot == 0)
	*slot = random_u32 (&seed) % 2 ?
		  mspace_malloc (msp, size) :
		  mspace_memalign (msp, 64 << random_u32 (&seed) % 4, size);
      else if (random_u32 (&seed) % 4 == 0)
	mspace_realloc_in_place (msp, *slot, size);
      else
	{
	  mspace_free (msp, *slot);
	  *slot = 0;
	}
      if (step % 64 == 0 && check_usage (msp, step))
	return 1;
    }

  for (int i = 0; i < N_SLOTS; i++)
    {
      if (slots[i])
	mspace_free (msp, slots[i]);
      slots[i] = 0;
    }
  return check_usage (msp, n_steps);
}

static int
test_usage_needs_no_walk (int n_chunks)
{
  mspace msp = create_mspace ((size_t) n_chunks * 128, 1);
  void **chunks = calloc (n_chunks, sizeof (void *));
  f64 walk_time, usage_time, start;

  for (int i = 0; i < n_chunks; i++)
    chunks[i] = mspace_malloc (msp, 48);
  for (int i = 0; i < n_chunks; i += 2)
    mspace_free (msp, chunks[i]);

  start = unix_time_now ();
  walk_heap ((mstate) msp);
  walk_time = unix_time_now () - start;

  start = unix_time_now ();
  mspace_mallinfo (msp);
  usage_time = unix_time_now () - start;

  printf ("%d chunks: walk %.3f ms, usage %.3f ms\n", n_chunks,
	  walk_time * 1e3, usage_time * 1e3);
  free (chunks);
  return check_usage (msp, n_chunks) || usage_time > walk_time / 10;
}

int
main (int argc, char *argv[])
{
  if (test_usage_matches_walk (64 << 20, 200000))
    return 1;
  if (test_usage_matches_walk (2 << 20, 200000))
    return 1;
  if (test_usage_needs_no_walk (4 << 20))
    return 1;
  printf ("heap usage OK\n");
  return 0;
}
