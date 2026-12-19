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

## Method

The counted set is the 872 functions of sets A, B and C of the
[function inventory](../RE-012-node115-node-runtime-function-inventory/README.md). [calltargets.py](calltargets.py)
takes their edges from RE-001 `decode.load()` (capstone): direct calls, direct jumps that leave the function, and
`lea` RIP-relative operands, kept when the destination is the start of an `.eh_frame` function other than the
caller. Every distinct target is a row of [targets.tsv](targets.tsv):

- `counted`: the target is itself a counted inventory row (its gap is the inventory's gap);
- `registered`: a node115 window starts there (any component; component and dependency are listed);
- `unregistered`: no window; the RE-001 `owners.tsv.gz` owner, class and rule are listed.

`compared_callers` counts the callers that have a registered window. Vtable slots are not edges here; they are
in the [vtable closure](../RE-012-node115-node-runtime-vtable-closure/README.md).

[verify.py](verify.py) decodes the same 872 extents again with GNU objdump (not capstone) and requires the same
target set, the same caller count per target and each size equal to its FDE extent. Negative controls: dropping
the only caller of `0x14994f0` and moving one target by one byte are both detected. All numbers below are in
[offline.log](offline.log).

## Result

| Class | Targets | Bytes |
| --- | ---: | ---: |
| counted (inventory A/B/C) | 480 | 500,918 |
| registered, first-party component | 413 | 236,925 |
| registered, dependency tag (vendored-crates 511, rust-core 501, rust-alloc 212, rust-std 23) | 1,247 | 449,812 |
| unregistered | 193 | 248,436 |
| **distinct targets** | **2,333** | |

objdump finds 7,787 call, jump and lea sites with these 2,333 targets, and no disagreement.

The 193 unregistered targets, by inventory row:

| Inventory row | Targets | Bytes | Meaning |
| --- | ---: | ---: | --- |
| library | 22 | 20,420 | only node-runtime callers, vendored-crate Locations |
| open | 26 | 64,827 | only node-runtime callers, `/rustc/` Locations only or proved elsewhere (includes the 40,220 B `0x55ea030`) |
| not listed | 145 | 163,189 | also called from outside node-runtime: shared helpers of other owners |

49 unregistered targets (49,020 B) are called from at least one function that already has a window, so the call
fields of those windows point at code nobody has compared yet. The largest are `0x5b1d0f0` (4,460 B, 5 callers),
`0x2309b80` (4,242 B), `0x2ac3a80` and `0x2ca6e30` (3,464 B each), `0x5642360` (3,451 B), then rmp_serde, chrono,
serde_json and hashbrown instantiations; 27 of the 49 have no owner in the owners table. The full list is the last
command of [offline.log](offline.log).

## Observations for the owners

- `0x4847fc0` (913 B) is a `library` row of the inventory (vendored Location) but the owners table proves it
  `component:node-runtime`; the two rules disagree and its owner is unsettled.
- Two targets are registered under node-runtime without a dependency tag but are not inventory rows: `0x15001f0`
  and `0x15b68f0`. They were registered after the last inventory refresh; the next `inventory.py --write` adds them
  to set A.

## Limits

- Indirect calls (through registers, vtables, the GOT) are not edges. Jumps through a jump table stay inside the
  function and are not targets.
- The class column reads the registry at the time of writing. The test accepts classes that move from unregistered
  to registered; the binary columns (target, size, counted callers, inventory row) must reproduce exactly.
- When the inventory is refreshed, rerun `calltargets.py` and rebind this packet's MANIFEST.
