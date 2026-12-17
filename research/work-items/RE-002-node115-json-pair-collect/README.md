# RE-002 · Serde sequence writers over pairs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Four full FDEs | Unmasked equal | Equal outside ELF relocations | Qualified | Raw exact |
| --- | ---: | ---: | ---: | ---: |
| [Earlier Wave 3 inputs](../RE-002-i3929-harness-same-extent-wave3/) | 6,973 / 7,372 | 6,964 / 6,988 | 0 | 0 |
| [Rust pair iterator](src/main.rs) | 6,997 / 7,372 | 6,988 / 6,988 | 4 | 0 |

Only compiler output enters [bodies.bin](bodies.bin). Ten unchanged
STT_FUNC sections preserve both accepted and rejected alternatives.
Every four-byte ELF operand stays zero. Nine target bytes within
these unresolved operands happen to equal zero.

## Evidence and interpretation

The [earlier collection harness](../RE-002-i3929-dep-coverage-wave1/harness/bin_ps/)
uses a deque or tree iterator returning pairs to `Serializer::collect_seq`.
Rebuild that pattern with licensed Serde 1.0.229, serde_json 1.0.154
and the common [allocator fixture](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs).
The probe serializes representative fields. Neither the concrete payload
types nor their actual serializations are established.

| FDE start | Length | Observation | Representative layout |
| --- | ---: | --- | --- |
| 0x2532d50 | 1,835 | The key serializer dispatches via an early jump table | Tag, grouped array |
| 0x2545090 | 1,835 | The key serializer stores an opening object delimiter | Single field, grouped array |
| 0x2572c40 | 1,851 | Pair stride 104, second field offset 64 | Eight and five 64-bit words |
| 0x258a350 | 1,851 | Pair stride 136, second field offset 64 | Eight and nine 64-bit words |

- The short functions pass the serializer first to the nested array
  helper. The earlier ordinary field adapter had the other argument
  order. An out-of-line grouped-array writer reproduces all ten
  previously different literal bytes per caller. The observed value
  helper at 0x254fa00 stores an opening and closing bracket.
- Two independently emitted 1,835-byte symbols have equal code bytes.
  Their key relocation names differ. Both pass the literal check at both
  starts. The two observed key helpers at 0x275c010 and 0x2bc8160
  distinguish representative labels only. Their semantics remain
  unresolved. The [report](comparison.json) retains both alternatives
  and all remaining recorded failures.
- The long functions already had the expected stride. Selecting a
  64-byte key corrects the second-field displacement in two instructions
  in each. Both key calls go to 0x291f650. Their value calls go to
  0x2921360 and 0x28a2b00 respectively. These observations fill no fields.

The scope is the four original, previously unqualified Wave 3 IDs.
Retain their earlier results as prior candidates. No other FDE, nested
serializer or first-party code earns credit. All 96 relocations,
the package graph and whole-binary equality remain open.

## Verification

Check the signed image digest, complete FDE extents and source ELF
sections. Compare every same-length compiler body using only declared
RELA offsets. Recheck all 24 earlier literal mismatches. Flip one bit
at every new literal byte, omit every single relocation, and shift all
four starts in both directions. Require all 6,988 mutations, 96 omissions
and eight shifts to fail qualification. Test the Rust probe's tuple
layouts, tree and deque ordering, nested arrays, empty sequences and
compact and pretty JSON. Only the independent fixture tests execute.

## Reproduction

The [offline log](offline.log) records isolated Rust 1.95.0 builds and
static ELF comparisons. Use explicit target x86_64-unknown-linux-gnu,
Python 3.14 and Capstone 5.0.7.

```sh
set -e
p=research/work-items/RE-002-node115-json-pair-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for pass in 1 2
do
  out=$(mktemp -d)
  python3 -B "$p/rebuild.py" --build-dir "$out"
  python3 -B "$p/rebuild.py" --objects "$out/target/x86_64-unknown-linux-gnu/release/deps"
done
```
