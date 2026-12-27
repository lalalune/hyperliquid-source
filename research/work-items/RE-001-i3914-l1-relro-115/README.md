# RE-001 #3914 · L1 read-only pointers on node #115

Which objects are behind the eight unassigned `.data.rel.ro` addresses in
[the L1 inventory](../RE-001-node115-l1-shared-binary-inventory/data.tsv)?
Static Linux x86-64 ELF analysis of `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are virtual. No execution of the capture.

## What the callers establish

[verify.py](verify.py) verifies the 923 inventory extents against the FDEs and decodes
each one to its end. [records.json](records.json) lists all 34 RIP-relative LEAs
of those addresses across 15 functions. The per-address caller sets have the
inventory's cardinality and first caller. This scan is scoped to those functions.

| Table | Callers | Drop | Debug method | Size / alignment |
| --- | ---: | --- | --- | --- |
| 0x643b520 | 1 | null | 0x2786fb0 | 12 / 4 |
| 0x646eb38 | 5 | 0x38f7430 | 0x3915460 | 24 / 8 |
| 0x649dbb8 | 1 | 0x4e50aa0 | 0x4ecced0 | 24 / 8 |

Context at `0x27726a0` materializes the first table once and stores it twice,
at stack offsets 0x70 and 0x80. The 293-byte method was identified as
[base::Time formatting](../RE-001-node115-first-party-debug-wave1-census/README.md).
A wrapper of chrono 0.4.38 NaiveDateTime is a layout witness. Its private source
definition cannot be inferred from size and alignment alone.

Each of the [six utils callers](../RE-001-i3914-utils-rmp-hash/README.md)
supplies the other tables in RCX alongside the error address in RDX,
a 43-byte unwrap diagnostic at 0x7a1618, and a location in R8. The
indirect call resolves to 0x1680c30 in all six cases. Rust's conversion of
rmp-serde 1.3.0 encode::Error to a Debug object produces the same layout.
The copies have distinct 70-byte drop and 796-byte formatter destinations.
The two source sections in [probe.o](probe.o) are reached from the return
functions via PC32. Their absolute slot relocations name the typed methods.

The [three data windows](../../data-windows/l1-shared-relro-115.json)
are assigned to foundation as shared base and library data. The complete
96 file bytes equal the compiled sections in [probe.bin](probe.bin) before
relocation, reusing the error section twice. Of those, 56 bytes are independent
of relocation. The other 40 are zeros in both files. Their five RELATIVE
addends are observed in the target and checked separately. Method code and
independent placement are outside this data comparison.

## Five LocalKey words

| Word | Accessor | Slow path | Consumer | L1 LEAs |
| --- | --- | --- | --- | ---: |
| 0x641ce88 | 0x1879450 | 0x26a0430 | 0x29af3c0 | 7 |
| 0x6420040 | 0x1d92440 | 0x26a0430 | 0x29af3c0 | 5 |
| 0x64624c8 | 0x3000c80 | 0x3f11000 | 0x3f13310 | 7 |
| 0x647b330 | 0x3f1a8a0 | 0x3f11000 | 0x3f13310 | 1 |
| 0x64978f0 | 0x484e0a0 | 0x4e39080 | 0x4f0a070 | 7 |

Every LEA into RDI is immediately followed by a direct call. Each consumer
moves RDI to RAX, clears EDI, then calls through [RAX]. The
[LocalKey probe](../RE-006-i3915-randomstate-localkeys/README.md) reproduces
the single pointer to a FnOnce wrapper for std RandomState::new::KEYS.
All five pointers are entirely relocated. No data windows are claimed for them.

Reusing the [compiled accessor and TLS witness](../RE-002-node115-clap-randomstate-tls-link/README.md)
at 0x1668ce0 gives 224 of 300 equal bytes before placement. Relax the two
GOTTPOFF instructions at fields +3 and +43 to the witnessed -1104 and place
the PLT32 call at +51 using the observed slow destination. All five 60-byte
FDEs then match without masks. Each 83-byte slow path matches the disjoint
witness with its single E8 resolved to the same destination. Changing either
TLS field or the call binding independently breaks every comparison. This
adds no code coverage. Runtime TLS state, other references, outstanding
function matches and the module identity gate remain open.

## Offline replay from the repository root

```sh
d=research/work-items/RE-001-i3914-l1-relro-115
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/verify.py" --rebuild
python3 -m unittest discover -s tests -p test_l1_shared_relro_115.py -v
```

Rust 1.95.0 release with one codegen unit, overflow checks and v0 probe symbols.
The locked dependencies use repository paths. The LocalKey probe retains its
own compiler flags. Default replay uses the saved object. Rebuilding checks
the extracted bytes, symbol roles and records. [Offline output](offline.log)
includes the byte corruption, method swap and wrong accessor controls.
