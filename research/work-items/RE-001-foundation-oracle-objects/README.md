# RE-001 #3906 · Buffered reference oracle change maps

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Do the map arms of the two consuming Content
readers use the signed guard observed in the [sequence arm](../RE-001-foundation-oracle-rows-281e590/)?

## Evidence

ELF VAs with exclusive ends. The parent calls at 0x21815da and
0x213ebde lead to wrappers 0x2124520 and 0x2125830. Their parent
descriptors at 0x2181716 and 0x213ece7 both resolve via 0x642bdd8
to VoteGlobalAction::SetReferenceOracleConfig. Each wrapper has
three direct calls to its map reader.

| Error type | Reader / call | Full map visitor | Entry reader | Key / change |
|---|---|---|---|---|
| MessagePack | 0x1fcc080 / 0x1fcc1c6 | 0x278e8f0..0x278ebf8 | 0x21e6c70 | 0x2121af0 / 0x2100f20 |
| JSON | 0x1fda8d0 / 0x1fdaa57 | 0x2794d60..0x279503d | 0x21e2bb0 | 0x211eb80 / 0x2062270 |

Both value readers load the same five-field UnvalidatedReferenceOracleConfigChange
descriptor via 0x642b818. The MessagePack sequence and map arms call
the same key and value decoders through different entry readers. The
[log](offline.log) records each edge and the duplicate-field branches
for m, n, r, k and c. Both maps grow via 0x64e65a8 to 0x43bc2f0
(72-byte rows, alignment eight) and call 0x2da2310. Both use the
13 bytes at 0x5f7454 for duplicate rejection.

## Implementation and comparison

[rows.rs](rows.rs) extends the MIT sequence probe with the JSON
error specialization. The signed capacity model for optional text
skips release for the minimum sentinel and zero. Replacing it with
String changes just JLE to JE at 0x278eb02 and 0x2794f52, respectively.
Option<String> produces 799 and 736 bytes. Mode names, field types,
key alias and original Rust representation remain inferred.

| Visitor | Raw equal | Equal outside fields | Fields | LSDA bytes |
|---|---|---|---|---|
| 0x278e8f0 | 721/776 | 720/720 | 14 | 28 |
| 0x2794d60 | 679/733 | 677/677 | 14 | 28 |

Two clean builds agree on both bodies and records. Each mask admits only
one FDE. [census.json](census.json) retains raw difference offsets, hashes,
bindings, helper comparisons, unwind records and both negative controls.
[bodies.bin](bodies.bin) holds the original compiled visitors. All masks
are four-byte PC32, PLT32 or GOTPCREL displacements with addend -4.
The verifier resolves the GOT slots, personality pointer, unwind import,
CIE and FDE references and checks CFI allowing trailing alignment NOPs.
Each LSDA agrees in full. Sibling entry and custom error substitutions,
one-byte shifts and size changes, and 12,072 single-bit flips fail.

Two relocation-qualified visitors, zero raw-identical. Growth, Vec
cleanup, both custom errors and the JSON entry reader agree outside
their fields. The MessagePack entry reader is 479 vs 463, builder
472 vs 432 and row drop 48 vs 53 bytes. No additional helper or
sequence credit. Recursive operands, linked data, vtables, behavior
and whole-ELF identity remain open. No gate change. Next isolate
the two error paths of the 0x21e6c70 entry reader.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone and pyelftools.
Use fresh directories and the cached dependencies from the locked
foundation L1Map visitor harness. ThinLTO, 64 codegen units, v0 symbols,
overflow checks, no-op linker. No captured or probe executable runs.

```sh
set -eu
d=research/work-items/RE-001-foundation-oracle-objects
for i in a b; do taskset -c 0-4 bash "$d/build.sh" work/ora74$i; done
python3 -B "$d/census.py" work/ora74a work/ora74b >work/ora74-replay.log
cmp "$d/offline.log" work/ora74-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x278e8f0 --stop-address=0x278ebf8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2794d60 --stop-address=0x279503d artifacts/node/115/hl-node
```

Append --write to the census command to regenerate the records and
bodies. Initial registration uses `python3 -B "$d/register.py" --write`
followed by `make catalogue`.
