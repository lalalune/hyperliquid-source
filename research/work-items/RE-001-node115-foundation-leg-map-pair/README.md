# RE-001 #3906 · Why does the LegMap tag error expect an array?

Foundation, vendored-crates. Static Linux x86-64 hl-node #115 at
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 25c55fd3c2. No target or probe execution. No gate change.

## Evidence

All ranges are half-open ELF VAs. The registered Bole token map
[0x3738070,0x373830f) loads six bytes from 0x7c8b42 (LegMap) and
calls 0x2f69630 at 0x3738173 (e8 b8 14 83 ff). The callee spans
[0x2f69630,0x2f6a14a), FDE 0x11c1b7c. Its +0x10 length check and
two word comparisons select the ten-byte _ExtStruct case. This caller's
six-byte name takes the ordinary path.

The array path calls the 4,424-byte UserTokenLegState model at 0x320b510
twice, at +0x240 and +0x26f. The special name path calls 0x3801b30 at
+0x86d with the extension tag. Its Expected table at 0x646b1b0 and the
ordinary length error table at 0x6462408 share formatter 0x38db6c0
(an array of length 2). This distinction is visible even though the
special name is unreachable from the map call.

The second path starts at 0x3733060. Its call at 0x3733194
reaches 0x326d210. That Reserve model passes the same LegMap name
at 0x326db6d. The sequence path at 0x326e402 calls 0x3045220,
which also passes LegMap at 0x3045250. Both reach the second window
[0x2f793e0,0x2f7a149). It calls 0x32eb1d0 at +0x222 and +0x47a.
The tag visitor at 0x37f8e80 and the ordinary length checks use
0x646c5b0 and 0x6462348, also pointing at 0x38db6c0. Both element
readers qualify separately in these builds. The outer Reserve
reader remains unmatched.

## Implementation and comparison

The MIT probe puts a second derived newtype around the two-element
array, using the existing RE-008 model for each element. In the
extension sequence this makes the first item an array, so its visitor
rejects the signed tag. The single-wrapper control instead gives the
tag to the element visitor. This explains the extra wrapper in the model.
Pair is an inferred layout and visitor role. The original name is unknown.

Two builds reproduce both complete STT_FUNCs. Default and explicit
binary configurations have identical bytes for each type. Count each
target once. Zero raw-identical functions.

| Element model | Target | Raw equal | Equal outside fields | Single-wrapper bytes |
|---|---|---:|---:|---:|
| UserTokenLegState | 0x2f69630 | 2,699/2,842 | 2,686/2,686 | 3,008 |
| ReserveLegState | 0x2f793e0 | 3,292/3,433 | 3,277/3,277 | 3,701 |

bodies.bin contains the unlinked bytes. census.json includes the raw
differences, destinations, hashes, CFI and identical LSDA tables (52 and
48 bytes). Mask only each object's 39 four-byte PC32, PLT32 and GOTPCREL
relocations. Addends are -4 except +896 and +968 on the later dispatch
references. Each set of 225 + 18 + 18 signed entries beginning at
0x64e7cc and 0x653124 lands on the compiled labels.

Replay rejects a shifted start, truncation, an opcode change, dropped
fields and altered dispatch entries. Each flipped displacement passes
masking but changes the destination. Reconstructing bases from target
operands checks consistency. It does not predict final placement.

Eight of 14 helper comparisons qualify for each model, including both
tag visitors, the element readers and the numeric arms via slots
0x64e2730 and 0x64e26d8. The shared error drop at 0x30273d0 differs at
equal length 56. The copied-byte visitors differ at 0x2f7e330 (458/270)
and 0x2f7e6c0 (223/343 source/target). Four sysroot helpers have no
candidate in the selected objects. No helper credit. The short-read
descriptor, panic line/column pairs and Expected tables leave full path,
vtable, CIE, personality, recursive binding and final ELF identity open.
Next isolate why the copied-byte visitors differ when both models are
compiled together.

## Reproduce

Repository root, Linux x86-64, fresh paths, rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use assertions.
The existing Cargo lock supplies alt_state_decode, serde, rmp-serde
and jemalloc. build.sh compiles legs.rs as an rlib and probe.rs as a
four-unit ThinLTO consumer with overflow checks and v0 symbols.

~~~bash
base=research/work-items/RE-001-node115-foundation-json-evm-user-rows
p=research/work-items/RE-001-node115-foundation-leg-map-pair
for i in a b; do
  bash "$base/build.sh" work/deps75$i
  bash "$p/build.sh" work/deps75$i work/legall85$i
done
bash "$p/build.sh" work/deps75a work/legall85c control
python3 -B "$p/rebuild.py" work/legall85{a,b,c} >work/replaylegall85.log
cmp "$p/offline.log" work/replaylegall85.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial capture adds --write to rebuild.py. Register with the same
census.py using --register and regenerate with make catalogue.
