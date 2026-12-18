# RE-001 #3906 foundation — reference oracle change rows at 0x281e590

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7f719da741. Static question for the foundation
map-reader allocation in RE-001-node115-foundation-owner-evidence —
which 72-byte rows does this consuming L1Map visitor collect?

## Evidence

One complete ELF VA interval [0x281e590, 0x281e898), .text FDE
0x114cce8. At 0x28749d2 the MessagePack dispatcher calls 0x2181100.
Its length error references slot 0x642bdd8 and the 0x5e8395 descriptor
for VoteGlobalAction::SetReferenceOracleConfig. Both 0x21815da and
0x2181f3b call 0x2124520. All three calls from that wrapper to
0x1fcc080 lead to the same map reader. Its sequence path at
0x1fcc106 enters this visitor. It divides the
remaining Content span by 32 and caps the initial reservation at
0x38e3 rows (floor of 1 MiB / 72). The empty case uses a dangling
pointer of 8. The growth slot 0x64e65a8 resolves to 0x43bc2f0
which supplies alignment 8 and stride 72 at +0x26. The loop calls
0x21ef360, treats tag 3 at result +24 as error and tag 2 as end.
It hands the rows to 0x2da2310. Duplicate rejection uses the 13 bytes
at 0x5f7454 and 0x18bdb30, the MessagePack custom error path.

At 0x21ef4c2 the pair reader calls 0x2121af0 for the key. At
0x21ef5c2 it calls 0x2100f20 for the value. Its sequence-length
error references slot 0x642b818, a RELATIVE to 0x5e6c37 containing
`struct UnvalidatedReferenceOracleConfigChange with 5 elements`.
The map path independently supplies one-byte names on duplicate
branches. The table follows the order of reads on the sequence path.

| Field | Sequence call VA | Reader | Duplicate name VA | Model |
|---|---|---|---|---|
| m | 0x21016b9 | 0x200c700 | 0x5e52ac | optional three-way mode |
| n | 0x2101720 | 0x200ce60 | 0x5e53e7 | optional machine word |
| r | 0x2101a52 | 0x200cd60 | 0x5e52a8 | optional text |
| k | 0x2101b85 | 0x200bdf0 | 0x5e6c36 | optional boolean |
| c | 0x2101eb8 | 0x200bdf0 | 0x5e5371 | optional boolean |

The final two readers coincide. The two map branches and spellings
are distinct. The k then c ordering follows the foundation visitor
harness votes.rs, as do the mode spellings. The field models are
inferences. In particular the first and last readers store absent
bytes 3 and 2. Reader 0x200cd60 uses INT64_MIN at +8 for absent
text and calls the key's reader for present text. Row drop at
0x277ade0 tests the second capacity at +40, skipping overflow on
negation and zero. The vector drop at 0x277b800 skips nonpositive
capacities at +0x55. The visitor uses the same signed guard at
+0x212. The model constructs only the sentinel or valid capacities.

## Comparison and limits

rows.rs uses the signed capacity model from RE-001-foundation-optional-text-281be30,
the repository L1Map visitor and an independently instantiated change
record. Two locked offline ThinLTO builds produced identical comparison
records. One full STT_FUNC, 721/776 raw equal, 720/720 outside the 14
four-byte PC32, PLT32 or GOTPCREL fields (addend -4). Zero raw matches,
one relocation-qualified, zero unmatched among the selected bodies.
census.json retains the compiled and target hashes, field offsets,
symbols, destinations, helper differences and unwind bytes. bodies.bin
is the unlinked compiled body. The checker validates decoded operands,
slots, _Unwind_Resume, CIE personality, FDE instructions apart from link
fields and trailing zero alignment, and the 28-byte LSDA.

A String for r changes just JLE to JE at +0x212. Option<String>
produces 799 bytes. The checker rejects every single low-bit flip,
a one-byte shift, truncation and extension. Growth, vector destruction
and custom error agree outside their own relocation fields. Compiled
versus target lengths for next_element_seed are 1239 vs 1240, for
from_unique_rows 472 vs 432 and for row drop 48 vs 53. No helper
credit. Nominal key type, full value schema, helper implementations,
transitive data, vtables, unwind outside this visitor, link layout
and whole ELF identity remain open. No gate change. Next compare
the two cleanup paths of 0x21ef360 against the compiled pair reader.

## Reproduce

From the repository root on Linux x86-64 with assertions enabled.
The checker imports the optional text packet's object and unwind
routines. build.sh uses the RE-001-node115-foundation-l1-map-serde-visitors
harness lockfile, vendored sources and allocator with rows.rs as the
probe module. rustc 1.95.0, opt-level 3, ThinLTO, 64 codegen units,
overflow checks and a no-op linker. No captured or probe binary runs.
See offline.log for versions, checks, control hashes and decoded edges.

```sh
p=research/work-items/RE-001-foundation-oracle-rows-281e590
bash "$p/build.sh" work/oracle-a
bash "$p/build.sh" work/oracle-b
python3 -B "$p/census.py" work/oracle-{a,b} >work/oracle.log
cmp "$p/offline.log" work/oracle.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
for r in 281e590:281e898 21ef360:21ef838 2100f20:210225c 277ade0:277ae15 277b800:277b890; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

For initial generation append --write to census.py and register.py,
then run make catalogue.
