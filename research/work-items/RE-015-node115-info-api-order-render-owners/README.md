RE-015 node 115 info-api: the shared order-row renderers belong to orderbook, not info-api
==========================================================================================

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Issue: 3921 (lead owner review of windows registered as info-api after the mapped-inventory snapshot).
Static reading only. The captured binary is not executed. This packet registers no window and does not
change any byte comparison. It changes the component of eight windows and corrects their labels.

Method
------
owners.py builds a direct call index of the ELF (every E8/E9 rel32 in .text whose target is an FDE start,
with the call site inside an FDE). From each target it walks up through unregistered callers and stops on
each path at the first registered window (depth limit 8). The registry is research/byte-windows.json plus
the shards in research/byte-windows/. The targets themselves are walked through. Output: observations.json.
The test checks the binary facts again (the direct caller lists). Registry-dependent fields (anchor
components) are recorded as of this commit's parent on main.

Observations
------------
- The four renderers 0x23db9b0, 0x23dbe90 (resting order and priority row, perp and spot) and 0x23de9f0,
  0x23de360 (trigger order row, perp and spot) have 2 to 6 direct callers each. Most of those callers are
  unregistered. Walking up, each renderer reaches exactly one info-api window: the openOrders market
  collector 0x23d3510 (perp) or 0x23d3800 (spot), through 0x2367170 or 0x2362850. Each one also reaches
  between 6 and 9 orderbook windows and windows in action-dispatch, risk, l1-shared and (for some)
  dex-registry, action-wire and foundation.
- The child collectors 0x234e5f0 and 0x236a2e0 are called only by the renderers, and the child lookups
  0x2427800 and 0x2427470 only by the collectors. This is the recursion for child orders inside the
  renderers, so it has the same owner as the renderers.
- 0x23ddd90 has the same bytes as 0x58ec4f0 (exact-copy job, node115-xcopy-23ddd90). 0x58ec4f0 is
  registered as orderbook (Perpetual trailing order row). Its callers reach orderbook, action-dispatch, risk,
  dex-registry and l1-shared windows and no info-api window. 0x23ddd90 itself has the same caller pattern
  as 0x23db9b0.

Inference
---------
The renderers turn a book slot into a row that block processing (orderbook, risk and action paths) and
the info-api openOrders query both use. They are order-book code that info-api calls. They are not info-api
code. Under rule (h) in AGENTS.md (attribute each window to the component that owns the code), the eight
windows registered directly as info-api move to orderbook:
node115-info-order-slab-23db9b0, -23dbe90, -23de9f0, -23de360 and node115-info-child-orders-234e5f0,
-236a2e0, -2427800, -2427470. Their labels no longer start with openOrders. The two Vec collectors keep
their rust-alloc dependency tag. The census scripts of RE-012-info-order-slab-115 and
RE-012-info-child-orders-115 now emit the same component and labels.

node115-xcopy-23ddd90 is left to the hourly exact-copy job, which sets a copy's owner from its own callers
and checks its records against the registry. Its info-api caller 0x2427800 is now orderbook.

Unknowns: the exact source type (row struct name) and whether the orderbook or l1-shared lane is the
better home. orderbook matches the registered twin family at 0x58e..0x594.. Indirect callers are not
counted.

Effect on info-api: 8 windows and 8,818 bytes (1,237 + 1,611 + 1,401 + 1,671 + 523 + 523 + 955 + 897)
leave the info-api first-party count. No byte status changes.

Files: owners.py, observations.json, offline.log, MANIFEST.sha256. Test:
tests/test_info_api_order_render_owners_115.py.
