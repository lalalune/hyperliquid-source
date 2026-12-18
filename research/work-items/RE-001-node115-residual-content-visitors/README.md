# RE-001 #3929 | Two buffered Unvalidated sequences

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 44136e308d. Two empty-attribution S3 ledger FDEs belong to
serde_core 1.0.229 VecVisitor with serde 1.0.229 private SeqDeserializer.
Dependency vendored-crates, research allocation foundation.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. From the checkout root run

```sh
p=research/work-items/RE-001-node115-residual-content-visitors
d=research/work-items/RE-001-node115-residual-delayed-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
a=$(mktemp -d work/content-a.XXXXXXXX)
b=$(mktemp -d work/content-b.XXXXXXXX)
for root in "$a" "$b"; do
    bash "$d/build.sh" "$root"
    bash "$p/build.sh" "$root" "$root/content"
done
python3 "$p/check.py" "$a/content" "$b/content"
objdump -d -Mintel --start-address=0x389ccd0 --stop-address=0x389cf1c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38a9790 --stop-address=0x38a99b7 artifacts/node/115/hl-node
```

The first build script provides the RE-008-alt-state-type-decoders
state library with its existing Unvalidated definition, locked offline
dependencies and jem_abi allocator. The second compiles probe.rs using
those rlibs with ThinLTO, opt-level 3, checked overflow and 16 codegen
units. No captured or probe executable runs. Use --register on check.py
to write the comparison and update dep-vendored-crates-06.json.

## Observations and interpretation

The coordinates below are ELF VAs with exclusive ends. File offsets for
these functions are VA minus 0x1000. Both callers are registered serde
ContentDeserializer paths. Each loop consumes 32-byte Content elements,
tests tag 0x16, bounds capacity by 0x20000 (1 MiB divided by 8), and
stores eight-byte elements. Each passes the same eleven bytes at
0x7db279, `Unvalidated`, to a newtype reader. The count overflow
Location at 0x6473fb8 resolves to the path ending in serde/src/private/de.rs
at 0x443ca6, line 1575 column 21. Both builds point to the count increment
at those coordinates under a different build prefix. The growth slot
0x64e60f8 resolves to 0x43bbcd0. Both unwinds call 0x3b62630 to drop
Content. The rebuilt symbols identify different error types.

| Caller and call site | Visitor FDE | Newtype reader | Error type | Raw | Outside relocations |
| --- | --- | --- | --- | --- | --- |
| 0x3968dc0 at 0x3968e12 | 0x389ccd0..0x389cf1c | 0x3a9c2d0 | rmp_serde | 542/588 | 540/540 |
| 0x396cda0 at 0x396cdf2 | 0x38a9790..0x38a99b7 | 0x3a9d1f0 | serde_json | 505/551 | 503/503 |

The first checks the returned byte against 9 at 0x389ce08. The second
checks RAX against -1 and 1 at 0x38a98b8 and 0x38a98c1. The probe uses
u64 for the inner type. The wrapper name and stride are observed.
Its precise semantic type is unresolved.

## Results and limitations

bodies.bin concatenates both complete compiler symbols. comparison.json
stores their offsets, hashes, raw mismatches, object symbols, callers,
FDE and exception bytes. Two builds agree. The checker masks only twelve
four-byte PC32, GOTPCREL or PLT32 fields per body with addend -4, checks
every displacement and referenced slot, and rejects truncation and
a one-bit change at each byte independently. All 40 LSDA bytes match
per function at 0x2ce230 and 0x2ceff8. CFI agrees after excluding
linked references, record length and four trailing DW_CFA_nop bytes
present only in the JSON object. There are two relocation-qualified
bodies and zero raw-equal bodies. No gate change.

For a failed control, replace the import of Unvalidated in a temporary
probe with `#[derive(Deserialize)] pub struct Unvalidated<T>(pub T);`
and compile with the same script using that file. This emitted 587 and
550 bytes with direct PLT32 grow_one calls. Both miss the corresponding
FDE size by one byte. No credit for that pair. The caller contexts,
inner reader behavior, allocator, transitive drops, personality, remaining
data and whole executable are outside this comparison. Next distinguish
possible eight-byte payloads using the newtype readers' visitors.
