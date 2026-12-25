RE-008-i3928-staking-finish-owners-115: owners of the five staking finish-line rows
===================================================================================

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only (no execution). Issue #3928. Registry state read at origin/main ad09483ebf.

The week-old owner table (research/work-items/RE-001-node115-function-owners/owners.tsv.gz) lists five
uncompared functions as staking. Four of them have the rule "inventory" or "callers-first-party", which
means only the old address-proximity staking inventory put them there. This packet rechecks each owner from
the callers, the receiver passed in, the callees and the panic Locations.

Run: python3 -B research/work-items/RE-008-i3928-staking-finish-owners-115/verify.py
(output is offline.log after its first line; tests/test_staking_finish_owners_115.py checks that).

Observations (offline.log)
--------------------------

| start | size | callers (direct, or call through the named GOT slot) | other facts |
|---|---|---|---|
| 0x3d73d00 | 532 | 3 direct calls, all from 0x3d6fbe0 | no Location; only callee is jemalloc sdallocx |
| 0x3d6fbe0 | 930 | 1 direct call, from 0x44770f0 | no Location |
| 0x36c8780 | 645 | GOT 0x64e50f0: 0x2399040, 0x53445f0, 0x5344800, 0x2bdf8f0, 0x54a9c70, 0x54b66b0 | rdi is always lea [r14+0x3f08] or [r14+0x4a78]; in the last three the previous call is 0x36cab90 with the same rdi |
| 0x3c3c260 | 3409 | GOT 0x64e7740: six csigner dispatch bodies | Location l1/src/c_staking/jailing.rs:38:61 |
| 0x36c93c0 | 4584 | GOT 0x64e50e8: 0x2399040, 0x53445f0, 0x5344800 | entry mov r14, rsi; calls 0x36cab90 with rdi=r14, and 0x36c7f70 |

Registry facts at ad09483ebf (not in offline.log, because the registry keeps changing):
0x36cab90 is the staking window "staking snapshot step: history insert, LazyLock force and 1000-row trim";
0x36c7f70 is the staking window "staking has_quorum"; 0x2399040, 0x53445f0 and 0x5344800 are the
action-dispatch "vote option and vote" copies, and they pass the same r12 = state+0x3f08 (or +0x4a78) to
0x36c93c0 and then to 0x36c8780. 0x44770f0 is unregistered; the owner table gives it component:assets
(inlined Locations), and the assets lead's part list labels it dex_registry Clearinghouse::register_asset.
0x3d6fbe0 calls 0x3d8e4e0, an assets window (FlatMap drop_in_place).
0x2bdf8f0, 0x54a9c70 and 0x54b66b0 are unregistered exchange bodies (owner table: component:exchange).

Decisions (inference)
---------------------

- 0x3c3c260: staking (own Location, jailing.rs). Unchanged.
- 0x36c93c0: staking. It takes the object at state+0x3f08 and passes it to the staking snapshot step,
  and it calls staking has_quorum. That object is the receiver type of registered staking code.
- 0x36c8780: staking. It is called on the same receiver as 0x36cab90, right after it, in three exchange
  end-of-block bodies, and on state+0x3f08 from the vote dispatch. It is a method of the staking history
  type (staking-p01 notes: newest key of an L1Map<u64, _> history), not an exchange function.
- 0x3d6fbe0 and 0x3d73d00: NOT staking. Their only caller chain is 0x44770f0 (assets/dex-registry
  register_asset), there is no staking data or callee, and the one first-party callee is assets code.
  Owner by callers: assets. They belong in the assets inventory when matched.

Effect on counts
----------------

None of the five is a registered window, so this changes no registry entry and credits nothing.
RE-008-i3928-staking-function-inventory-115 (total_function_windows 709) already excludes
0x36c93c0, 0x36c8780, 0x3d6fbe0 and 0x3d73d00 and includes 0x3c3c260 (set B). Once matched,
0x36c93c0 and 0x36c8780 each add one row to the staking inventory; 0x3d6fbe0 and 0x3d73d00 do not.

Unknowns
--------

- The type name at state+0x3f08 is not recovered here (no Location or string names it).
- 0x44770f0's owner rests on the owner table and the assets part list, not on a fresh check in this packet.

Addendum 2026-12-25: 0x4224b30 (3,480 B, inventory set P, owner unknown)
------------------------------------------------------------------------

Observation (offline.log, target 0x4224b30): its only reference is GOT slot 0x64e8d08, called from seven
FDEs: 0x3691520, 0x3c3b2b0, 0x3c3c260, 0x4224130, 0x422c320, 0x4dff980 and 0x5b2aa70. It references
no first-party Location (only btree navigate.rs and once.rs).
Registry facts at 613eaa771d (not in offline.log): 0x3c3b2b0 is the staking signer gate, 0x4224130 the
staking "Current stake by active owner" and 0x422c320 the staking stage_reward_guard; 0x3c3c260 is the
jailing body (jailing.rs:38, above). 0x3691520, 0x4dff980 and 0x5b2aa70 are unregistered. Its callees
include the staking windows 0x3bcb9a0 and 0x3bcc5b0 (l1map_from_iter_addr_u64) and 0x3d70a50 (active owner
minimum stake projection).
Decision (inference): 0x4224b30 is staking. Four of its seven callers are staking code, it builds its
maps with staking helpers, and nothing ties it to another component. The part lists named 0x3691520,
0x4dff980 and 0x5b2aa70 as its callers; the first two are in the consensus and vendored-crates lists by
address only. Their owners are not settled here.
