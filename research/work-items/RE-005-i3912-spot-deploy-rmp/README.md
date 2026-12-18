# RE-005 #3912 · SpotDeployAction in two MessagePack writers

Component `action-wire`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `55710c1d70090f32f07ae1040f0c28e1297a34e4`. Static ELF VAs throughout.
Neither the node nor a harness executable was run.

## Evidence

The [action dispatcher table](../RE-005-i3912-action-enum-calls/operands.tsv)
identifies tag 27 in two callers. The call opcodes and rel32 destinations are
rechecked here. Each writer uses the first qword as a niche, mapping a
nonnegative value to 8 and otherwise clearing bit 63 (0x538700e..0x5387028
in the first). The tables at 0x92239c and 0x9223dc have 16 verified relative
offsets each. The compiler emits 15 calls to the struct-variant helper and
one to the newtype-variant helper per writer.

| Call VA | Complete .eh_frame FDE range, end exclusive | Raw equal | Equal outside relocations | LSDA |
| --- | --- | --- | --- | --- |
| 0x4d84dfa | 0x5386ff0..0x5388943 | 5820/6483 | 5803/5803 | 0x3a4f1c |
| 0x4d8777a | 0x5388950..0x538a2a3 | 5819/6483 | 5803/5803 | 0x3a50ac |

Two disjoint FDEs, two distinct Rust STT_FUNCs, zero raw matches, two
relocation-qualified matches, zero unequal extents. Each has 170 equal
decoded CFI rows and a raw-equal 400-byte LSDA with 64 call sites.
The unlinked text is identical between the two compiler symbols and stored once.
Their relocations differ. The assignments follow the two nested string writes
in each struct-variant helper. At 0x51180b0 the calls at +0xa7 and +0xea
reach 0x57cf860 and 0x57cf5d0 respectively. At 0x51183e0 the calls at
+0x97 and +0xd7 both reach 0x57cf5d0. The two compiled helpers have distinct
versus shared write_str symbols accordingly. This is an inference about the
instances. Helper sizes differ. No additional copies are inferred or credited.

## Rust model and controls

[The patch](candidate.patch) applies only to a disposable copy of the MIT
RE-010 serializer crate. In the original, registerToken2.spec is a bare TokenSpec.
At 0x50ae242 the target calls TokenSpec at 0x5a29e90. On success it boxes
the 64-byte content, writes tag 0x13 at 0x50ae29b and references the 11 bytes
`Unvalidated` at 0x91b781. Using Unvalidated<TokenSpec> reproduces the
442-byte field helper outside its relocations. The registerToken variant
remains a direct newtype. With the original bare spec and the same Token
module placement the two MessagePack symbols were 6712 bytes each.

Eleven calls per writer reach 0x50ba9f0, the
[pointer form of Unvalidated<Token>](../RE-005-node115-unvalidated-token-content/README.md).
Moving the Token declaration to a different module separates its generated
serializer from Unvalidated in this two-unit build. The 253-byte helper
matches outside relocations. The choice of the cancel module is a codegen
experiment only. The original module is unknown. Leaving Token in vote_global
with the wrapped spec gave the 250-byte helper and 6472-byte writers.
With neither change the original build gave 6701 bytes. No source changes
were made to RE-010 or to its vendored crates.

[Raw comparison](comparison.json) contains the two symbols, every relocation
and destination, fixed and raw difference offsets, and child comparisons.
The only masks per function are 66 PC32 (65 byte literals and one table),
79 PLT32 and 25 GOTPCREL fields of width four, addend -4, from the object.
Every literal and table slot is checked against the ELF. Changing the
first opcode, truncating by one byte or perturbing any single table entry
is rejected. The full symbol names from the initial build are retained.
For repeat builds only the compiler hash suffixes of names are ignored
by RE-010 short(), as checkout paths affect those hashes. Text, offsets,
destinations, unmasked comparisons and helper body digests must reproduce.

## Reproduce

From the root, use fresh build directories and leave work/mod free for
the disposable sources. The harness uses its existing Cargo.lock, vendored
serde 1.0.229 and rmp-serde 1.3.0. Cargo +1.95.0 builds offline and locked
for x86_64-unknown-linux-gnu with opt-level 3, overflow checks, ThinLTO,
two codegen units and -C save-temps. See [offline output](offline.log).

```sh
P=research/work-items/RE-005-i3912-spot-deploy-rmp
python3 "$P/check.py"
python3 "$P/check.py" --build work/spot-rebuild-a
python3 "$P/check.py" --build work/spot-rebuild-b
python3 "$P/check.py" --build work/spot-bare --bare
python3 "$P/check.py" --register
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Remaining gaps

Per writer, nine distinct local child targets match outside relocations,
eleven differ in size and SideMap at 0x50ebe40 differs at equal length.
Three GOT or external destinations are recorded only. No children are
registered here. Full callee, data, vtable, linker and exception metadata
identity and a component denominator remain open. No gate change.
Next compare the 0x51267b0 and 0x5127ef0 newtype-variant callees with the
two candidate write_str paths, including their allocator calls.
