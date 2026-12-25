# RE-005 #3912 — Optional caps in Hip3DeployAction pretty JSON

Component action-wire, vendored-crates dependency. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 3fc756412f. Static analysis only. The
[earlier sequence census](../RE-002-node115-json-l1map-pair-seq/offline.log)
reported no compiled body for 0x253e360. Does the value use a plain u64
as in the original RE-010 serializer model, or can this path write null?

## Evidence

The .text FDE at 0xd201fc covers ELF VA [0x253e360, 0x253eb5b).
Subtract 0x1000 for file offsets in this section. At 0x28c3d18 in the
Hip3DeployAction writer 0x28c34d0, variant index 7 and the 19 bytes at
0x5feec2 (`setOpenInterestCaps`) select 0x261d540. Its call at 0x261d751
reaches this collector. The same literal and index in the sibling at
0x28c2e08 lead through 0x261eef0 to the already registered 1,950-byte
compact collector 0x2540be0. Neither caller receives credit.

The ring step at 0x253e495 advances 40 bytes, and 0x253e49e takes
the second element at +24. The tree path calls 0x238c050. The branch
at 0x253e714 tests the discriminant against one. The equal path calls
the u64 decimal writer at 0x25fba40 from 0x253e729. The unequal path
stores `null` at 0x253e788. This supports the layout of
`(String, Option<u64>)` in this writer. The node's exact source types,
accepted input discriminants and update semantics are unresolved.

## Reproduce

Use Linux x86-64, cargo and rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Run from the repository root.
The [driver](driver.rs) adapts the MIT iterator and tree wrapper from
[RE-002](../RE-002-i3929-json-collect-seq-p10/harness/src/main.rs).
The other map shapes and synthetic enum provide additional users of the
generic writers. The RE-010 decoder harness supplies the locked libraries
(Cargo.lock SHA-256 f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655).
The [build script](build.sh) uses 16 dependency units, three driver units,
optimization 3, overflow checks and ThinLTO. No executable under study runs.

```sh
set -eo pipefail
p=research/work-items/RE-005-hip3-caps-253e360
for d in work/caps151a work/caps151b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/census.py" --builds work/caps151a work/caps151b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x253e360 --stop-address=0x253eb5b artifacts/node/115/hl-node
```

Use fresh output directories. Add `--write` to the paired comparison to
regenerate the body and report. This packet registers no window: the
registered candidate for 0x253e360 is
`node115-json-pretty-l1map-optu64-253e360`, landed independently first.

## Implementation and comparison

Both builds yield identical object bytes and [records](census.json).
One of one new FDEs qualifies outside relocations, zero raw-equal and
zero unmatched. Raw equality is 1,917/2,043 and fixed equality is
1,915/1,915. The masks cover exactly 20 PLT32, eight GOTPCREL and four
PC32 fields of four bytes each, addend -4. The linked STT_FUNC, FDE
extent, CIE and frame program agree after excluding the CIE distance
and initial PC. No LSDA or vtable call was observed.

Changing Cap to u64 removes the matching specialization. The sole
remaining 2,043-byte collector also occurs in the positive build and
fails at 1,547 fixed bytes. This is a same-size negative. Every low-bit
mutation changes a fixed byte or a resolved operand. One-byte truncation
and extension fail. See [offline.log](offline.log).

## Results and limitations

Six helper bodies qualify outside their own relocations, including
the decimal and tuple-element writers, reserve and three panic functions.
The five memcpy calls use the same import. The panic string and
three serde_json source locations agree at line and column level, with
different path prefixes. The local five-byte tree wrapper tail-jumps to
a 520-byte step, while the node calls a 552-byte function directly.
The verifier separately replays the 552 placed bytes at offset 15508 in
[Wave 20](../RE-002-node115-wave20-mono-link/linked-code.bin). All agree.
This identifies the existing BTree iterator without duplicating credit.
The helper chain, link placement, runtime behavior and full component
identity remain open. No gate change. Next compare the outer 0x261d540
and 0x261eef0 writers using the same optional-value model.
