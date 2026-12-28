# RE-012: call targets of node-runtime in node #115, and which are compared

- Component: `node-runtime` (issue #3927). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The
  binary is read as data and never run.
- Question: the identity gate needs the component's call targets as well as its functions. Which functions do the
  counted node-runtime functions reach by direct call, tail jump or RIP-relative address (lea), and which of those
  have no window?
- Claim status: observation (edges decoded from the ELF, registry and owners-table lookups). No window, gate or
  denominator changes.

## Exclusion copy at 0x5347470

The [borrowed set collector](../RE-012-i3927-exclusion-collect/README.md)
closes the dependency at the call at 0x5b2af21. [Both decoders](exclusion-collect.log)
still find 8,703 sites across 901 functions. Of the 2,392 targets, 434 are
counted and 1,956 have other comparisons. The remaining two at 0x2e1b6b0
and 0x55ea030 span 49,274 bytes.

## Computed peer IP view at 0x5b2aa70

The [placement](../RE-012-i3927-computed-ips-placement/README.md)
adds 15 sites. Of seven new direct destinations, six have windows.
The 994-byte exclusion collector at 0x5347470 lacked a comparison at that snapshot.
[Both decoders](computed-ips.log) agree on 8,703 sites in 901 functions.
Of 2,392 destinations, 434 are counted, 1,955 have other windows and
three lack comparisons.

## Synchronous reply at 0x5a5dbc0

The [placement](../RE-012-i3927-rpc-reply-placement/README.md) adds
six direct calls. New destinations are membership at 0x4fac7e0, range
at 0x4dce320 and collection at 0x5acca00. All three have registrations.
[Both decoders](rpc-reply.log) agree on 8,688 sites in 900 functions.
Of 2,385 destinations, 434 are counted, 1,949 have other windows and
two lack comparisons.

## Map quorum check at 0x56471b0

The [placement](../RE-012-i3927-map-quorum-placement/README.md) adds
nine sites. The five new destinations at 0x51dda90, 0x5346790, 0x5624e60,
0x5644440 and 0x5acb4f0 already have windows. [Both decoders](map-quorum.log)
agree on 8,682 sites in 899 counted functions. Of 2,382 destinations,
433 are counted, 1,947 have other windows and two still lack windows.

## Request builder at 0x38d9c60

The [placement](../RE-012-i3927-request-builder/README.md) adds a direct
exemption check and two calls to the same destructor. Both destinations
have action-wire registrations. [Both decoders](request-builder.log)
agree on 8,673 sites in 898 counted functions. Of 2,377 destinations,
433 are counted, 1,942 have other windows and two still lack windows.

## History merges at 0x5acfd40 and 0x5ad0110

The [two placements](../RE-012-i3927-history-merge-placement/README.md)
resolve four calls from the runtime startup and execution workers.
[Both decoders](history-merges.log) agree on 8,670 sites in 897 counted
functions. Of 2,375 destinations, 433 are counted, 1,940 have other
windows and two lack windows. These are 0x2e1b6b0 and 0x55ea030
(49,274 bytes combined). Only 0x55ea030 has a compared caller.

## Boxed gossip polls at 0x2ad5980 and 0x2ad6560

The [two placements](../RE-012-i3927-connection-polls/README.md)
add compared callers to 19 existing target rows. The [two decoders](connection-polls.log)
agree on 8,648 sites in 895 functions. Four direct targets still lack windows.

## CLI future destructor at 0x2a9ae10

The [compiler comparison](../RE-012-i3927-cli-drop-glue/README.md)
moves an already counted body from C to A. Its five direct helper targets
each gain a compared caller. Both [decoders](cli-drop.log) still agree on
8,648 sites in 895 functions. Four of the 2,363 targets lack windows.

## Connection work at 0x2aa59f0 and 0x2aa7750

The [two specializations](../RE-012-i3927-connection-work-drop/README.md)
add 46 direct sites. Both [decoders](connection-work.log) agree on
8,648 sites in 895 functions. Of 2,363 targets, 431 are counted,
1,928 have other registrations and four lack windows (51,545 bytes).
The four are 0x2e1b6b0, 0x55ea030, 0x5acfd40 and 0x5ad0110.

## Suspended startup at 0x2aa1170 and 0x2c8d400

The [two placements](../RE-012-i3927-suspended-startup/README.md)
add 58 direct sites and no new destinations. The [two decoders](suspended-startup.log)
agree on 8,602 sites in 893 functions. Of 2,363 targets, 429 are counted,
1,928 have other registrations and six lack windows (53,957 bytes).

## Boxed startup cleanup at 0x2c85400

The [inlined join](../RE-012-i3927-nested-startup-drop/README.md)
accounts for 14 more direct references to seven previously registered
targets. The [two decoders](nested-startup.log) agree on 8,544 sites
in 891 functions. Of 2,363 targets, 427 are counted, 1,928 have other
registrations and eight lack windows (56,041 bytes).

## Outcome metadata cache lock at 0x25034f0

Both callers now reach a [compared constructor](../RE-012-i3927-outcome-lock-placement/README.md).
Its eight direct calls to seven existing targets bring the
[decoded site count](outcome-lock.log) to 8,530 in 890 functions.
Of the 2,363 distinct targets, 426 are counted, 1,928 have other
registrations and nine lack windows (57,545 bytes).

## NV stream admission at 0x5a89540

The [admission helper](../RE-012-i3927-nv-stream-admission/README.md) adds
four direct calls to the inventory. Three go to 0x5a3cfc0 and one to
0x5a41650. Both destinations were already registered. The [new comparison](admission.log)
covers 8,522 sites in 889 counted functions. Ten of 2,363 distinct
targets still lack windows. The poll calls admission indirectly through
0x64ebfd0, so that edge appears in the relocation audit only.

## Shared message release at 0x230bc90

The [376-byte message cleanup](../RE-012-i3927-shared-message-drop/README.md)
is now registered under consensus. Its runtime caller is 0x2c83b40.
[Recounting](shared-message.log) the same 8,518 sites leaves 425 counted
targets, 1,928 other registrations and 10 unregistered targets (58,892
bytes). Eight of the ten have a registered caller. The following counts
are earlier snapshots.

## #3927 refresh for 888 counted functions

On `f7ff93846f2` with the [expanded inventory](../RE-012-node115-node-runtime-function-inventory/),
Capstone and GNU objdump agree on 8,518 direct reference sites and 2,363
distinct targets. Adding the two callers increases the caller counts at
`0x38d2920`, `0x4de6f50` and `0x5630000` and adds `0x57faad0`
as a target via the direct call at `0x561b667`. ABCI has registered `0x452aab0` again. Of all targets, 425
are counted, 1,927 have other registrations and 11 remain unregistered
(59,667 bytes). Nine of those 11 have a caller with a window.
[Independent decode and controls](refresh-3927.log) found no disagreements
and detected a missing caller and a shifted target. Registration alone
leaves helper identity unresolved.

## #3927 refresh on 2026-12-26

The [updated inventory](../RE-012-node115-node-runtime-function-inventory/)
counts 886 functions. Capstone and GNU objdump agree on 2,362 distinct
targets across 8,514 call, jump and address-taking sites. Of these, 425
are counted functions and 1,925 have other registered windows. The
[peer work destructor](../RE-012-i3927-peer-work-drop/README.md)
at 0x5a49fd0 is now counted. The current registry no longer lists
0x452aab0, previously an ABCI window. The
[12 remaining targets](targets.tsv) span 60,700 bytes. Nine are reachable
from a caller with a registered window. Registration alone does not show
that a callee matches. [Both corruption controls](offline.log) were detected.

The [artifact startup](../RE-012-i3927-artifact-start/README.md)
at 0x4ec71b0 increases the compared-caller count for 13 targets.
Its two incoming calls use the pointer at 0x64e7418. Those indirect
calls fall outside this direct-reference inventory.

Registering the [step sampler](../RE-012-i3927-step-sampler/README.md)
changes the compared-caller counts of eleven targets. It was already in
the counted set, so its outgoing edges are unchanged.

The old table used 889 callers and reported 2,392 targets. Removing
callers reassigned by the ownership review changes the set of outgoing
edges. The difference in target counts is not a count of new matches.
The method and observations below describe the earlier inventory.

## Method

The counted set is the 866 functions of sets A, B and C of the
[function inventory](../RE-012-node115-node-runtime-function-inventory/README.md). [calltargets.py](calltargets.py)
takes their edges from RE-001 `decode.load()` (capstone): direct calls, direct jumps that leave the function, and
`lea` RIP-relative operands, kept when the destination is the start of an `.eh_frame` function other than the
caller. Every distinct target is a row of [targets.tsv](targets.tsv):

- `counted`: the target is itself a counted inventory row (its gap is the inventory's gap);
- `registered`: a node115 window starts there (any component; component and dependency are listed);
- `unregistered`: no window; the RE-001 `owners.tsv.gz` owner, class and rule are listed.

`compared_callers` counts the callers that have a registered window. Vtable slots are not edges here; they are
in the [vtable closure](../RE-012-node115-node-runtime-vtable-closure/README.md).

[verify.py](verify.py) decodes the same 866 extents again with GNU objdump (not capstone) and requires the same
target set, the same caller count per target and each size equal to its FDE extent. Negative controls: dropping
the only caller of `0x14994f0` and moving one target by one byte are both detected. All numbers below are in
[offline.log](offline.log).

## Result

| Class | Targets | Bytes |
| --- | ---: | ---: |
| counted (inventory A/B/C) | 406 | 463,463 |
| registered, first-party component | 474 | 292,013 |
| registered, dependency tag (vendored-crates 591, rust-core 581, rust-alloc 220, rust-std 25) | 1,417 | 560,513 |
| unregistered | 46 | 104,045 |
| **distinct targets** | **2,343** | |

objdump finds 8,192 call, jump and lea sites with these 2,343 targets, and no disagreement.

The 46 unregistered targets, by inventory row:

| Inventory row | Targets | Bytes | Meaning |
| --- | ---: | ---: | --- |
| open | 6 | 46,420 | only node-runtime callers, `/rustc/` Locations only or proved elsewhere (includes the 40,220 B `0x55ea030`) |
| not listed | 40 | 57,625 | also called from outside node-runtime: shared helpers of other owners |

14 unregistered targets (16,330 B) are called from at least one function that already has a window, so the call
fields of those windows point at code nobody has compared yet. The largest are `0x4dfe6d0` (4,777 B, owners proved consensus),
`0x2c85400` (1,504 B), then async drop and poll bodies near `0x2aa1000` and `0x2c8d400`; 13 of the 14 have no owner
in the owners table (`0x595a6b0` has been registered since the 2,360 refresh). The full list is the last
command of [offline.log](offline.log).

## Observations for the owners

- `0x4847fc0` (913 B) was a `library` row of the inventory although the owners table proves it node-runtime. It is the
  derived serde `visit_seq` of `VisorTimeLock` (its `expected` slot reads "struct VisorTimeLock with 4 elements"); the
  inventory now counts it under rule C own-type-serde, so it is a counted target here.
- `0x15001f0` and `0x15b68f0`, registered under node-runtime after the first inventory, are now set A rows
  (counted). `0x15b68f0`'s owners-table lead is `component:foundation` (rule registered-claim), not a proof.

## Limits

- Indirect calls (through registers, vtables, the GOT) are not edges. Jumps through a jump table stay inside the
  function and are not targets.
- The class column reads the registry at the time of writing. The test accepts classes that move from unregistered
  to registered; the binary columns (target, size, counted callers, inventory row) must reproduce exactly.
- When the inventory is refreshed, rerun `calltargets.py` and rebind this packet's MANIFEST.
