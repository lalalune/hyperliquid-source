# RE-010 #3925 | SubAccountTracker byte sequence visitor

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9ec901fb6b. RE-010-i3925-vaults-tracker-rmp found a same-size
helper mismatch. Can the hashbrown allocator feature account for the
difference and can the visitor be placed at ELF VA 0x2f96470..0x2f967e2?
This is the existing vaults row serde-family-b-2f96470. Its prior
RE-002-node115-serde-family-b candidate is retained in its owning shard.

## Replay

Linux x86-64, rustc 1.95.0, Python 3.12.3, Capstone 5.0.7, pyelftools
0.33. Start at the repository root with an unused output directory.
No node, visor or compiled harness execution.

```sh
set -e
d=research/work-items/RE-010-i3925-vaults-tracker-seq
base=research/work-items/RE-008-alt-exchange-book-records
for p in "$d" "$base"; do (cd "$p" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/v15-seq
python3 "$d/prepare.py" "$out"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
export CARGO_TARGET_DIR=$out/control
(cd "$base/harness" && cargo +1.95.0 build -j 4 --release --offline --locked)
(cd "$out/trial" && cargo +1.95.0 fetch --locked)
for i in 1 2; do
    export CARGO_TARGET_DIR=$out/b$i
    (cd "$out/trial" && cargo +1.95.0 build -j 3 --release --offline --locked)
done
python3 "$d/check.py" "$out/b1" "$out/b2" "$out/control" >"$out/result"
cmp "$out/result" "$d/offline.log"
python3 -m pytest -q tests/test_serde_family_b_115.py
```

The locked dependency was already cached here. The first build reused
the control's dependency cache, the second used a clean target directory.
Use --write to regenerate binary records and JSON, --register to replace
the existing row through the registry, followed by make catalogue.

## Findings

The RE-008-alt-exchange-book-records workspace uses ThinLTO, opt-level 3,
overflow checks and hashbrown 0.15.2 with inline-more. In its independent
Rust schema (harness/l/src/exch.rs lines 51–54), Deserialize consumes
user_to_sub_accounts before sub_account_to_master. The 882-byte control
differs outside its relocation fields at 83 bytes between +412 and +527.
In particular the target tests the allocation size after adding 17 and
can skip sdallocx. Enabling allocator-api2 (locked 0.2.22) reproduces this
test. This isolates a build hypothesis and does not establish the original
version. Both resulting ELF files and inspected objects agree. The raw
unplaced body also equals the independently saved family B object.

The rebuilt STT_FUNC and FDE span 882 bytes. Only the FDE at 0x2f96470
matches after masking 23 four-byte relocation slots. With all 882 target
bytes zeroed, caller 0x318db60 supplies the struct description, expected
vtable, overflow and cleanup destinations, invalid-length handler and
vector/map drops. The latter reach the deallocator and hashbrown
locations. Six .data.rel.ro records name value.rs line 1096 column 17.
Nearest to the line 2489 hashbrown record selects 0x6473f88. This is a
layout assumption made after inspection. The other five fail.

The caller's two 2433-byte SeqMap readers use different expected tables
through their 122/132-byte visitors. The nested vector cleanup identifies
the first field. Each table selects two of the 395 masked U8Deserializer
candidates. After erasure, only 0x4712f80 and 0x4712830 respectively
lack other E8 references in .text. The scan includes unaligned bytes and
does not cover indirect calls. Both tables share the same method. Swapping
the helpers changes bytes +118, +119, +287 and +288.

For each zero object field, place the chosen destination plus addend -4
minus the field VA. The 14 choices, symbol names, field types and offsets
are recorded in records.json. Equality increases from 792 to 882 bytes
with one raw hit. Perturbed destinations, a shifted start, short input
and a flipped code byte fail. CIE and FDE compare after placing the
personality slot, CIE distance, start and LSDA pointer. The 56-byte LSDA
span matches, including four zeros beyond the encoded base. Eight
call-site records end at +882. No new physical window or gate credit.

This leaves helper bodies, shared vtables, external bindings and the
component denominator open. The two 903-byte sequence visitors at
0x1811450 and 0x47e8c70 reject this extent. Next isolate the extra
16-byte stack allocation and aggregate copies in those readers.
