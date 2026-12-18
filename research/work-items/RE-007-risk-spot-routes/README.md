# RE-007 #3916 · Spot placement with and without a reply prefix

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference base 5f7d912e51. Can one Rust routing path explain the four
uncompared spot_clearinghouse entries in RE-007-node115-risk-mapped-inventory?
Four whole-function comparisons, all unmatched. No gate change.

## Evidence

ELF VAs, ends exclusive. Each .eh_frame FDE spans 1,137 bytes.
The two call sites in each row are reached by decoding from their
respective caller FDE starts. The final column gives the start of the
112-byte ordinary reply relative to the buffer passed in rdi.

| Start | End | FDE | Calls from | Ordinary callee | Restriction table | Reply |
|---|---|---|---|---|---|---|
|0x5af0760|0x5af0bd1|0x13b2424|0x55604b2, 0x55f8e35|0x558bb80|+0x16e8|+16|
|0x5af0be0|0x5af1051|0x13b24ac|0x555e822, 0x55f9555|0x5591ce0|+0xb78|+16|
|0x5af1060|0x5af14d1|0x13b2534|0x5864143, 0x5939972|0x558cc90|+0x16e8|+0|
|0x5af14e0|0x5af1951|0x13b25bc|0x58673c3, 0x5939f12|0x5590380|+0xb78|+0|

The first two entries extend the observations of RE-010-node115-exchange-spot-routing
with object comparisons. The last two also use that packet's adjusted path,
but have a different ordinary call and return projection. These are four
disjoint bodies, two state layouts and one routing algorithm.

* At +0x3d the wide state calls 0x547ddf0 and the short state 0x547e210.
  A negative first extras word takes +0x47 to +0x87. Otherwise +0x73 calls
  0x547d430 or 0x547d910. Plan tag 3 falls through to zero the flag.
  Tag 2 reaches +0x89 with the low byte from plan +8. The other arm
  tests the kind byte against 2 and the client option against 1.
* At +0x9b an unsigned index at order +40 at or above state +160
  branches to the bounds failure at +0x431. Otherwise the row at
  [state+152] + 32*index supplies word (side XOR 1). It goes to r8.
  The descriptor at rsp+0x100 has first word 2. The call at +0x193
  receives rsp+0x1d0 in rdi. Seven 16-byte loads read the reply.
* The adjusted arm at +0x36f calls 0x55746e0 or 0x5573d40 with a
  72-byte replacement, 96 extra bytes, three words and the 20-byte user.
  Only its 0x1a3 status clears state +0x7bc, adds the table offset
  to r14 and calls 0x51d3200. Diagnostic 9 goes through slot 0x64e4ea8
  to 0x4524e40. The result becomes 0xf1 with cause 12. The ordinary
  copy does not inspect this status. Borrow, token and user names follow
  the exchange packet. The prefix's meaning remains unknown.
* Inspection of all 15 PC-relative references per FDE isolates two
  independent changes. Outside those decoded operands only +0x39f
  and +0x3a0 differ between state layouts for each reply layout.
  Holding state fixed, ten bytes change between reply layouts, covering
  the stack adjustment and seven load displacements. Source locations
  at 0x64bc818 and 0x64bc800 resolve to cl_trait.rs lines 637 and 626.
  0x64bc590 resolves to spot_meta.rs line 590. The target-only layout
  comparison supplies no mask for comparing the Rust build.

## Implementation and comparison

route.rs is a standalone, independently authored Rust object probe.
The signatures model the call boundaries. The external functions are
unresolved. fixtures.rs supplies local test implementations only.
The extra negative variant is a hypothesis based on A67 in the MIT
RE-001-node115-foundation-drop-layouts probe. Option of a single payload
compiled to an overflow test for signed minimum. The three-variant
model gives the observed sign test. No meaning is assigned to the
second negative variant. Error payloads, unused fields, the 16-byte
prefix and descriptor arms are layout hypotheses.

Both builds agree on each function and its RELA records. The first two
functions each measure 1,082 bytes. The last two each measure 994.
All 4,548 target bytes stay unmatched. No truncation or registration
mask. The 25 ordered operand checks in records.json include the signed
test, tag dispatch, bounds comparison, side inversion, clear, restriction
offset, diagnostic and reply stores. The object state variants differ
only at +814 and +815 decimal with the prefix and +726 and +727 without
it. All 10 target branches and the 7 source branches are recorded
separately. The object folds the order kind and client payload copies
and forwards the plain output pointer directly.

The object calls external Rust symbols indirectly where the node uses
several direct calls. The 12 source relocations and 15 target references
are not interchangeable. Each node FDE has six LSDA sites and cleanup
through 0x562da70 and 0x5b0dc30. The build has four sites and omits the
former cleanup. The wrapper CFA programs differ and are retained
alongside the LSDA and personality records.

The initial one-unit build emitted a 62-byte extras drop. Its second
vector used a single signed comparison. Requesting 16 codegen units
reproduces the target's separate negation overflow and carry tests.
All four wrapper cleanup relocations resolve to the same object symbol.
For 0x5b0dc30, 61/67 bytes agree raw and 59/59 agree outside two
GOTPCREL fields at +30 and +61. Placing both at slot 0x64df4a0 gives
67/67. The slot resolves to 0x635de30. CIE and CFA match exactly,
with no LSDA. Flipping each byte rejects all 67 after placement.
The existing foundation registration is untouched. No claim of linked call, helper, vtable, data,
unwind or whole-component identity. Next test a separate adjusted result
owner kept live across restriction insertion and diagnostic unwinding.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, Capstone 5.0.7.
Uses the locked jemallocator build also used by RE-007-risk-oracle-bin.
Only synthetic Rust tests run. No node execution. Scope is the listed
FDEs, callers, data references and cleanup helper.

    p=research/work-items/RE-007-risk-spot-routes
    for i in a b; do
      cargo +1.95.0 build --release --locked --offline -j5 --manifest-path src/node115-risk-question-rmp/Cargo.toml --target-dir work/ob-deps-$i
    done
    bash "$p/run.sh" >work/routes.log
    sed -n '/^node #115/,$p' "$p/offline.log" >work/routes.expected
    sed -n '/^node #115/,$p' work/routes.log | diff - work/routes.expected
    sha256sum -c "$p/MANIFEST.sha256"

The log preserves both bodies in hex. The two builds each run 216
route cases, the one-past-end panic and layout assertions. These check
the model only. For each target the checker rejects 15 changed reference
fields, eight changed decision or result operands and two boundary shifts.
