# RE-001 #3929 — the payload of RetraceLimit::Pct

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c2f57259cd. Two complete empty-attribution FDEs implement the
orderbook's derived MessagePack visitor for RetraceLimit. No gate change.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3, pyelftools 0.33 and Capstone
5.0.7. Run from the repository root. Only the saved objects are inspected.

```sh
p=research/work-items/RE-001-node115-residual-retrace
(cd "$p" && sha256sum -c MANIFEST.sha256)
a=$(mktemp -d work/retrace.XXXXXXXX)
b=$(mktemp -d work/prior.XXXXXXXX)
bash "$p/build.sh" "$a"
bash research/work-items/RE-001-node115-residual-untriggered/build.sh "$b" original
python3 "$p/check.py" "$a" "$b"
objdump -d -Mintel --start-address=0x38b3270 --stop-address=0x38b3356 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38b3500 --stop-address=0x38b35e6 artifacts/node/115/hl-node
```

Both builds use a temporary copy of the MIT RE-008-fam-a-order-decoders
state harness, locked offline Cargo with four jobs, the same two exercise
roots, and two ThinLTO links per library with 16 codegen units, checked
overflow and opt-level 3. The control retains the original Pct(u64).
The candidate wraps that integer in a derived Decibps newtype. Both
retain the original outer order declaration to isolate this comparison.
No claim is made for the outer declaration here. See residual-untriggered
for its independent correction. Use --register only to write the saved
body, comparisons and orderbook shard entries.

## Evidence and interpretation

The first FDE occupies ELF VAs 0x38b3270..0x38b3356 and the second
0x38b3500..0x38b35e6 (.text file offsets 0x1000 lower). Calls from
0x2f390a0 at 0x2f39221 and 0x2f3b750 at 0x2f3b8d1 reach them respectively.
Both call the field reader 0x3075890. That reader calls 0x38b3040 twice
and 0x38b3110 once. Those handlers distinguish Pct and Px. The variant
with discriminant one passes the two bytes Px at 0x7c61a4 to 0x2f54900
or 0x2f629c0. The other passes the seven bytes Decibps at 0x7c9474 to
0x2f4f140. The checker follows the PC-relative operands and independently
compares the referenced compiler literals to both target strings.
The newtype names, payload decoders and derived order-specific dispatch
support orderbook ownership. The market assignment is conventional.
These bytes cannot distinguish spot and perpetual instantiations.

## Results and limits

The primitive control produces 413 bytes per visitor. Both newtype
specializations produce the same 230 bytes. Each target matches 210 raw
bytes and all 210 outside its three PLT32 and two PC32 fields. Every
addend is -4 and every destination is checked. A truncated extent, the
sibling's displacements and low-bit flips at all positions are rejected.
The CFI agrees apart from CIE and start references. Neither FDE has an
LSDA. comparison.json retains the object symbols, hashes, relocations
and helper comparisons. bodies.bin stores one common body. Each separate
target interval receives credit once.

The two tag handlers, field reader and three newtype readers agree
outside object relocation fields. Their own operands and transitive
data, vtables and unwind records remain open. No helper is registered
here. Both callers are 404 bytes in the probe versus 432 in the target.
Next compare their unit-variant paths. The wire type name does not
establish percentage scaling, validation or trading behavior.
