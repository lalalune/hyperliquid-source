# RE-004 #3908 — Which size transitions record an address at 0x50ebc20?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs and independent Rust model, reference checkout
`6b1e0639b798de07054bd9c2f4eaa0cdefa019d3`. The assets allocation
follows the two quantity locations and the signed size operation.
The containing orderbook callers remain outside this claim.
RE-001-node115-loc-edge-50ebe1b recorded the conversion panic edge.
One relocation-qualified first-party window. No gate requested.

## Reproduce

From the repository root with the authenticated node:

```sh
p=research/work-items/RE-004-size-crossing-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x50ebc20 --stop-address=0x50ebe32 artifacts/node/115/hl-node
```

replay.sh builds sign.rs twice as a Rust 1.95.0 static library with
ThinLTO, four CGUs, overflow checks and opt-level 3. The only library
dependency is the pinned sysroot. The production object retains an
unresolved Rust ABI reporting call. Tests execute just the model and
use a thread-local counter at this boundary. offline.log contains
versions, input hashes, test output and the two-build verification.
Transient outputs stay under work/. The optional --write regenerates
bodies.bin (unmodified convert object text) and records.json.
No captured program was executed.

## Observations

FDE 0xf51700 covers [0x50ebc20,0x50ebe32). Both 16,153-byte FDEs
0x5901dd0 and 0x5909b30 call this body, at 0x590325f and 0x590afbf.
Each passes RCX = rsp+0x158 and reads output at rsp+0x790 on return.
These are two xrefs to one body. No caller bytes are counted.

* The dword tests at 0x50ebc34 and 0x50ebcb7 select tag 1 at
  RSI +0 and +288. For each selected side the qword at RDX +592
  must fit in signed 64 bits. A high bit takes the shared 0x50ebe0d
  panic path. Skipped sides do not perform this check.
* The first selected side adds size to the signed qword at +8.
  The second negates size before adding to the qword at +296.
  Signed overflow at 0x50ebc53 or 0x50ebce1 selects saturation and
  a report with zero in EDI via 0x64e4ea8 → 0x4524e40.
  0x6482770 identifies l1/src/qtys/impl_sz.rs line 39 column 1.
* The two sign encodings are computed with arithmetic shift, add two,
  and conditional move of zero for positive values. Thus positive is 0,
  negative 1, zero 2. A zero starting value skips insertion. Otherwise
  different codes include landing exactly on zero and passing through it.
  No updated quantity is stored. The calls at 0x50ebcac and 0x50ebd33
  pass temporary copies of the 20 bytes at +248 and +536 to 0x51d3200.
  The return path starting at 0x50ebd38 copies both addresses in input
  order regardless of insertion. Size, address and side names are inferred.
* Result unwrap uses a 43-byte literal at 0x7c95fa, slot 0x64df6a0
  resolving to 0x1680c30 and location 0x6482758 identifying
  l1/src/qtys/mod.rs line 848 column 1. The zero-sized, align-one
  vtable at 0x6484120 has its first method at 0x41d5100. The target
  method references TryFromIntError at 0x7c805b.

## Comparison and controls

A forward array map with negation before the second quantity load gave
436/530 raw agreement, with non-relocation differences in +0xb1..+0xba
and +0x11b..+0x16a. Loading before negation and filling the output via
reverse zipped iteration gives 492/530 raw and 490/490 equal outside
the ten four-byte object relocations. The return order is unchanged.
records.json pairs each relocation with its destination in order.
S + A - P placement reproduces 530/530 bytes. The in-object vtable
method also compares (263/293 raw, 261/261 outside eight fields).
Both CIE and CFI match without padding differences. Neither has LSDA.
The two shifted-base controls fail. One low-bit change in every byte
is rejected by comparison or placement, including all 72 masked bytes
across both functions. Five tests cover offsets, equality at zero,
sign reversal, duplicate addresses, low dword tags, skipped and oversized
inputs and saturation at both signed limits.

## Remaining gaps

The formatter is supporting evidence only. Its nested formatting calls
and data are placed at observed addresses without claiming independent
helper closure. Diagnostic source paths and coordinates differ. The map
insert compiled here is 489 bytes versus 547 at 0x51d3200. The target
is already registered as rust-alloc (node115-rsc-51d3200). No duplicate
credit is taken. The overflow reporter's signature is provisional.
No claim covers the linked binary, caller types or full assets denominator.
Next compare the map specialization with the existing 547-byte sysroot
model and check the address lifetime across the two callers.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads `l1/src/qtys/impl_sz.rs:39:1` (signed-size add alert) and `l1/src/qtys/mod.rs:848:1` (checked u64 -> i64
size conversion) in 0x50ebc20; both are macro invocation sites. The harness had both inline in `sign.rs`. Now
`signed_from_unsigned!(Sz)` sits at `mod.rs:848:1` and `checked_signed_add!(SignedSz)` at `impl_sz.rs:39:1` (`[path]` modules;
type, macro and method names are provisional), and `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`.
Negative result: a first version that moved the whole checked add into a macro method (`SignedSz::plus`) built a
538-byte `convert` with a different register assignment; the kept version moves only the alert call
(`SignedSz::add_overflow`, no track_caller, so the caller Location is the invocation) and builds the 530-byte body.
`verify.py` now records `target_location_equal: true` for both (compared with the #115 values it asserts above).
bodies.bin is unchanged; records.json changed only in these two Location records.
