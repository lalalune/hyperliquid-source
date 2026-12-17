# RE-009 #3923 | Rebuild the history insert at 0x2dbe650

Component abci. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference 5f0e671e97. Follow-up from the 7295492684 probe.
One complete relocation-qualified body. No gate change.

## Reproduced result

The record caller at 0x2754daf identifies the history specialization.
[matched.bin](matched.bin) is the unlinked 1,279-byte Rust symbol.
Two builds agree. The raw comparison has 1,196 equal bytes. All 1,195
bytes outside the 21 four-byte ELF RELA fields match, including the 28
internal branches. [matched.json](matched.json) records every field,
symbol, decoded destination, helper size, hash and comparison result.
Only the matching body is registered. The original negative result
below remains reproducible.

[vacant.rs](vacant.rs) replaces the vacant-entry implementation in the
temporary module. It matches on the occupied view to recover the mutable
value, inlines the insertion and passes the tree insertion result to the
enum constructor as a function. This source form allows the tree result
at rsp+0x10 to reuse the ring pair storage. No indirect constructor call
survives. The syntax of the original source is unknown.

The verifier checks FDE 0x11a4cf0, resolves the CIE, personality and
LSDA references and compares both frame programs. The 88-byte object
FDE includes four additional trailing DW_CFA_nop bytes relative to the
84-byte node FDE. Both lengths and all four zeros are checked. The
76-byte exception table at 0x281dac matches exactly.

The nine distinct direct callee addresses are checked against symbol
roles and FDEs. In this build only binary search at 0x24cab80 is also
raw equal (311 bytes, already covered). The other eight have different
extents, including both 100-byte compiled drop helpers versus 216-byte
node drops. Separate probes cover the latter. No additional helper or
twin credit is taken. The caller result establishes local code generation
only. It leaves linked placement and transitive helper identity open.

The 62/31 build changes bytes at 0x2dbe688 and 0x2dbe76e.
Independent one-bit changes to the first opcode, an internal branch
and each of the 21 external operands are rejected. See
[matched.log](matched.log).

## Original mismatch

The record copy at 0x2754c70 calls 0x2dbe650 at 0x2754daf. Compare
the complete ELF VA FDE [0x2dbe650,0x2dbeb4f) to the complete rustc
STT_FUNC in [candidate.bin](candidate.bin). The 1,291-byte object
exceeds the target by 12 bytes. [comparison.json](comparison.json)
retains the hashes, 21 operand pairs, 28 branches and six remaining
instruction differences. No shared mask or aligned byte count is used.

Both decode to 297 instructions. Pairing instructions by ordinal,
every internal jump reaches the same ordinal. The external references
have the same instruction prefixes and displacement widths. Their
positions shift after the insertion call preparation. All other bytes
agree except these stack operands.

| ELF VA | Access | Object | Node |
|---|---|---:|---:|
| 0x2dbe65a and 0x2dbea19 | stack adjustment | 0xf8 | 0xd8 |
| 0x2dbe9e0 | return buffer passed in rdi | rsp+0xd8 | rsp+0x10 |
| 0x2dbe9f7 | first word test | rsp+0xd8 | rsp+0x10 |
| 0x2dbe9ff | map pointer | rsp+0xe0 | rsp+0x18 |
| 0x2dbea04 | index | rsp+0xe8 | rsp+0x20 |

The four memory operands each use a three-byte shorter displacement
in #115. This accounts for the full size gap. The stack adjustment
immediates differ in value only. The node reuses the region that holds
the temporary 80-byte pair on the disjoint ring path at 0x2dbe7db.
The object has separate storage. The follow-up above reproduces the shorter frame.

## Interpretation

[main.rs](main.rs) instantiates the repository's MIT
[split-module L1Map](../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/mod.rs)
with the layout from [history cleanup](../RE-009-node115-abci-history-entry-cleanup/README.md).
A tree with fewer than 32 rows demotes before search (0x2dbe685).
An absent key in a ring of at least 64 rows triggers promotion
(0x2dbe761..0x2dbe7ac). A hit keeps the ring, including at the boundary.
The tree miss at 0x2dbe9f2 calls 0x26d6650, consistent with
VacantEntry::insert_entry. The bounds failure paths use the same
20-byte message and Location. The verifier reads both copies from the
object and the node through their relocations and checks
`base/src/l1_map/entry.rs:64:17`.

The direct calls are checked against symbol roles and target FDE starts.
This does not identify generic specializations in isolation. GOT slots
are read through RELATIVE entries and the unwind import through the PLT.
The input and temporary value drops at 0x2dbeb27 and 0x2dbeb3c go to
0x2dff370 and 0x24398e0 respectively. Independent comparisons are in
the adjacent entry and iterator cleanup packets. No vtable is observed.
Callee closure (especially 0x2373100 and 0x23adf90), unwind metadata,
original types, linked placement and whole-program identity remain open.

## Reproduce

From repository root on Linux x86-64, with rustc 1.95.0, Python 3.12
and Capstone 5.0.7. The verifier copies the two map modules and
the round-outcome-map allocator probe into temporary storage. It invokes
`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings
-Ccodegen-units=256 -Clto=thin --remap-path-prefix=<temporary>/base=base
--emit=obj`. The prefix remap only changes the source file path.
No Cargo dependencies or captured execution.

```sh
I=research/work-items/RE-009-node115-abci-history-insert-frame
python3 -B "$I/verify.py"
python3 -B "$I/matched.py"
(cd "$I" && sha256sum -c MANIFEST.sha256)
```

Two builds agree. The same-length 62/31 threshold control diverges at
0x2dbe685. Changing an opcode, an internal jump and a direct call each
fails independently. See [offline.log](offline.log). Next compare the complete
Vec collection helper at 0x2373100, including the iterator cleanup on
allocation failure and the reserve failure path.
