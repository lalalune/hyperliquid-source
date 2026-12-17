# RE-007 #3916 risk, part-risk-26, spot price routing

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT Rust in src/node115-risk-spot-value. No gate or registration.
The seed list was empty and neither 0x3bf4cb0 nor 0x3bf61d0 was a catalogue
window start. The conversion and report targets already have entries.

## Observations

The verifier reads the pcrel start and extent from .eh_frame at 0xe4f7b0
and 0xe4f88c using the indexed common CIE 0xca6ed8, checks complete linear
decode and checks immediate branch destinations in the second FDE.
The fold [0x3bf4cb0,0x3bf4f9f) loads r13 via GOT 0x64e78d0, calls it
at 0x3bf4e3b and tests rax. The nonzero word goes in rdx to 0x434f790
via 0x64e71b8. That body multiplies rax copied from rdx by rdi at
0x434f7ca..0x434f7cd. This supports replacing the old borrowed Px stub
with a nonzero scalar.

In [0x3bf61d0,0x3bf6514), zero rsi goes to the zero return at 0x3bf64b0.
Three lookups at self+0x58/0xa0/0x130 have empty and singleton paths.
Larger maps call 0x47172c0 and 0x3ed2180 (last lookup 0x3ed2b10).
The first two rows have stride 24 and values at +16. The last singleton
key is at +0x70. A hit whose 120-byte row word +0x30 equals the first
value branches to zero at 0x3bf6387. Misses and mismatch reach 0x3bf638d.

The token stride is 0x158, list pointer/length +0x58/+0x60. The scan at
0x3bf63d0 reads indices in order, bounds checks against self+0x20 and
tests row[index*32+8]. Zero tail-dispatches to 0x3c11570. Exhaustion
with a nonempty list reloads only element zero at 0x3bf6415. Its row's
second word selects another token. The second scan at 0x3bf6450 exits
to zero on exhaustion. On success 0x3bf6481 and 0x3bf648f call the same
helper for the found index then the original first index, without testing
the first result. The tail jump to 0x3c201e0 receives both results in
order, original first index and self+0x10. Out-of-range tokens and market
indices branch to distinct call sites at 0x3bf64c1 and 0x3bf64ce/4de.

## Interpretation and limits

Market, quote, exclusion and record names are inferred. PriceOps groups
the opaque context with three unresolved operations. The tests use trace
callbacks, including artificial conversion arithmetic. No live prices,
scale or helper equivalence inferred. The fold now reaches these callbacks
instead of always dropping nonzero tokens. The obsolete ext stub test was
replaced with fold and routing cases. ext::report remains a stand-in.
The existing locked indexmap 2.10.0, hashbrown 0.15.4 and equivalent 1.0.2
path dependencies are unchanged.

The first release experiment placed the link at bucket +0x40. Adjusting
the opaque prefix moved it to +0x30 (0x152ab). The singleton key still
loads from +8 (0x15296). Private bucket layout, malformed hash state,
helper ABI, panic details and outer codegen remain open. No raw state
casting. The new caller is 811 vs 751 bytes, callee 1104 vs 836 with
35 equal bytes at identical offsets, no masks. The older fold packet
describes the previous source. Only two ten-instruction scans compare
structurally. Each comparison renames registers locally by first appearance
and reduces branches to direction with an explicit back-edge check.
This loses forward destination identity. No relocation, vtable, full CFG
or whole ELF identity claim. Neither lead qualifies for registration.

## Evidence

- Change types: non-ui
- Test results: Run from repository root on the submitted revision with
  the commands below. offline.txt includes tool versions, exact locked
  Cargo command, eight unit tests and one binary smoke test.
- Proof of change: Direct selection, no recursive or later fallback,
  exclusion before bounds, two invalid index panics, zero quote propagation,
  conversion failure and cap in both balance representations are exercised
  across the suite. Flipping 0x3bf646f from JNE to JE in a private copy
  after digest validation fails the same scan comparison.
- Runtime logs: offline.txt contains static target disassembly and offline
  Rust results. Only independent Rust executed. No captured execution.

    p=research/work-items/RE-007-node115-part-risk-26-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py"
