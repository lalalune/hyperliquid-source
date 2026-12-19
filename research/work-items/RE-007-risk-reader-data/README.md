# RE-007 #3916 · Risk reader data and formatter bindings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 385e3aa69b. Does rebuilding the five MessagePack readers
also reproduce their referenced constants, pointer records and formatter
implementations? This extends the existing [ReferenceOracle](../RE-007-risk-reference-oracle-messagepack/),
[Oracle](../RE-007-risk-oracle-dispatch/) and
[SpotClearinghouse](../RE-007-risk-spot-clearinghouse-dispatch/) comparisons.
No new text credit or gate change.

## Reproduce

From the repository root with the earlier locked dependencies cached,
Python 3.12.3, pyelftools 0.33, Rust and Cargo 1.95.0, LLVM 22.1.2.

```sh
p=research/work-items/RE-007-risk-reader-data
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/risk-reader-data.log
cmp "$p/offline.log" work/risk-reader-data.log
make verify catalogue-check
```

[run.sh](run.sh) uses the three earlier Rust probes and the same
[Cargo.lock](../RE-007-risk-spot-clearinghouse-sequence/Cargo.lock).
It builds the common dependencies once and the consumer objects twice
per iterator set. The temporary scripts and objects stay under work/.
The probes use x86_64-unknown-linux-gnu, opt-level 3, overflow checks,
16 codegen units, ThinLTO import limit 75 and a no-op final linker.
No captured binary or compiled probe runs.

## Observations

The earlier builds remap the repository root to a dot. This yields
a 55-byte path in each rmp-serde Location. At 0x641f9b0 the target
length at +8 is 61. The first reader's original object fails this
comparison even though its text qualifies. To reproduce that control
run the following before applying the new path mapping.

```sh
d=$(mktemp -d work/risk-path-control.XXXXXXXX)
bash research/work-items/RE-007-risk-reference-oracle-messagepack/run.sh >"$d/log" 2>"$d/build"
head -1 "$d/build" >"$d/reference-oracle-messagepack.dir"
python3 -B "$p/verify.py" "$d"  # expected ValueError at 0x641f9b0
```

The additional compiler path remap uses the vendor prefix observed
at 0x43ca47. The four 24-byte records in each group now agree through
the path length, line and column. Each R_X86_64_64 references a slice
of a real object section. The verifier checks the section offset and
addend, target R_X86_64_RELATIVE destination and full filename. It
applies the same comparison to the error and struct descriptions.
No data bytes are masked.

All addresses are ELF VAs with exclusive ends. [offline.log](offline.log)
lists text hashes, FDEs, LSDA counts, tables, every data reference
by displacement address, nested pointer slots and complete raw spans.

| Reader | FDE range | Data references | Spans | Expected vtable |
|---|---|---:|---:|---|
| ReferenceOracle | 0x1b258c0..0x1b27f5d | 38 | 16 | 0x641ce90 |
| Oracle | 0x1b2a7f0..0x1b2dc0a | 45 | 22 | 0x641ce90 |
| Oracle | 0x31d2240..0x31d54df | 45 | 22 | 0x64624d0 |
| SpotClearinghouse | 0x197a6c0..0x197ea63 | 79 | 26 | 0x641ce90 |
| SpotClearinghouse | 0x31b5450..0x31b9838 | 79 | 26 | 0x64624d0 |

The two 32-byte vtables have a null drop slot, size 16 and alignment
8. The pointers at 0x641cea8 and 0x64624e8 resolve to 0x5c4f180.
The object definition selected by the actual Expected::fmt relocation
matches all 23 bytes and the unwind program there. It loads a slice
and tail-jumps through the output formatter's own slot +24.
The Display::fmt references select 0x24a7c50 or 0x46dd7f0. Both
19-byte FDEs match one pre-link body with one GOTPCREL at +15,
addend −4. The GOT cell at 0x64df720 selects 0x167fa70, consistent
with the object symbol Formatter::pad. These are dependency checks only.

## Results and limits

Across 286 non-table PC32 data uses there are 68 distinct VA spans
covering 1,188 file bytes, 44 distinct raw byte patterns and 17
dynamic pointers. Two builds agree on each reader's data, methods
and edges. Controls reject 1,188 individual low-bit flips, 136
one-byte boundary shifts, 173 redirects to byte-identical data at
different addresses and 170 wrong dynamic addends. Content equality
alone cannot choose between the two vtable addresses.

The five readers total 70,881 existing text bytes. [verify.py](verify.py)
checks their pre-link hashes, every RELA offset, kind, addend and
placeholder against the earlier records, reapplies those placements
and compares the complete FDEs and unwind programs. It also places
2,413 PC32 dispatch entries. This uses the observed target layout.
The result supports two groups of local constant copies with a shared
formatter. It does not identify the original linker or crate graph.
Transitive data and helper bodies, the output formatter's run-time
vtable, integrated placement and risk identity remain open.
Next resolve the separate ReferenceOracle reader at 0x323a950, where
the 9,507-byte build falls short of the 9,698-byte target before any
data placement.
