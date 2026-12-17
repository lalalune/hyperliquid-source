# RE-010 · 92-arm action check at 0x2bdb920: partial rebuild probe

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs. No captured binary was executed.

## Why this FDE

FDE 0x2bdb920..0x2bdba96 (374 B) has no registered byte window. It lies
between the action tag selector 0x2bdb5b0 and the tag dispatcher 0x2bdbaa0,
and its jump table 0x60a1f0 sits between their tables 0x60a080 and 0x60a360.
The RE-001 residual ledger lists it as an uncompared extent bracketed by
action-dispatch windows (an inference, not ownership; callers.py prints it).

## Observations (probe.json, offline.log)

* Two direct E8 callers, 0x2d3d06e and 0x2d3d630, both inside the
  uncompared extent 0x2d3cc30..0x2d3dd46, which the ledger brackets with
  action-wire windows ([callers.py](callers.py)).
* `sub r8, 0x86; cmovb r8, 0x14` maps the Action niche (tags 0x86.. at
  +0, dataful arm 20) to 92 table entries with no bounds check. The table
  has 19 distinct destinations (`arm_blocks` in probe.json).
* Arm 52 loads the boxed inner action at +0x20 and dispatches again
  (tail recursion turned into a loop). 67 arms store tag 0x1a2 and
  +8 = 0. Arms 0, 18, 28, 72, 74, 78 and 79 store 0x1a2, +8 = 1, +0x10 = 0
  and +0x20 = 0, an empty map in Some. Arms 2 and 13 compare a vector
  length at +0x18 and +0x30 with 10,001: at or above it they store tag
  0x158 and the vector address, below it they call a row function.
  Arms 3, 4, 7, 10, 14, 42, 43 and 44 pass the payload (+8) to one callee
  each. Arms 12, 35, 36, 37, 38, 39 and 89 pass a u32 from +0x40, +0x10,
  +0x50, +0x10, +0x20, +0xc and +0x58 to one shared callee 0x25e3b00.
  The third argument (rdx) is passed through unchanged.

## Rebuild ([main.rs](main.rs))

Names, payload types and the arm grouping are ours; only sizes, offsets
and tags come from the node. The Action layout (0xf0 bytes, niche from a
134-value arm-20 payload) follows the router packets. The result is
`Result<Option<BTreeSet<u32>>, Error>` with a `repr(u16)` error whose
valid tags span 0..=0x1a1, so `Ok` takes niche 0x1a2. An error built as
its own value stores tag before pointer, as the node does. Callees are
local `#[inline(never)]` stubs, so calls are direct E8 calls.

Result (rustc 1.95.0, `-Copt-level=3 -Coverflow-checks=yes
-Ccodegen-units=1`, two builds agree): 377 B against 374 B, 115
instructions each. With branch targets, call targets and RIP displacements
normalized, the instruction multisets are equal except one `jb` in the
node where the probe has `jae`. The order of blocks differs: 54
instructions are outside the longest common subsequence alignment.
**Partial. Not a byte match. No window is registered.**

## Negative results (scratch, not committed as variants)

These left the block order unchanged: reordering source arms, renaming
callees, early-return or `<` forms of the length guard (the early-return
form loses the 0x2711 compare), routing all asset arms to one call, stub
bodies, and external callee declarations (GOT calls, same order). A `_`
default arm adds a bounds check and trims the table. A plain `repr(u16)`
output enum stores the pointer before the tag.

## Unknowns

* What fixes the machine block order and the net-guard branch sense. The
  MIR-to-LLVM order is variant order in the probe; the scramble comes from
  machine block placement and branch folding.
* Real callee identities and the meaning of the empty-map result.
* The 3-byte size difference follows from the layout (jump encodings).

## Reproduce

~~~sh
p=research/work-items/RE-010-node115-action-check-2bdb920
python3 -B "$p/probe.py"            # committed results, no rustc
python3 -B "$p/probe.py" --rebuild  # rustc 1.95.0, rewrites probe.json and rebuilt.hex
python3 -B -m unittest -v tests.test_action_dispatch_check_2bdb920_probe_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
