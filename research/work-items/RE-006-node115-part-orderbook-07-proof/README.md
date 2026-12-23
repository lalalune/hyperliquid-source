# RE-006 #3915 | Midpoint builders 4 and 5 and the caller's 20 bytes

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. The tested Rust files and
fixtures are hashed in offline.log. Static analysis only.

## Changes and attribution

The catalogue at base registers the four 0x58f builders from
[RE-006-i3915-mid-builders](../RE-006-i3915-mid-builders/README.md).
Its exclusions include both rows below. The six-copy behavioral study
[RE-014](../RE-014-mid-market-order-builder-115/README.md) supplied the
original fixture convention and helper leads. No inferred address seeds.

Under src/node115-mid-market-order-builder, src/lib.rs now accepts a
caller value via build_for_user and retains build's 1..20 default.
The crate has no external dependencies. tests/adversarial_115.rs covers
guards, extremes, tick and record fields. The library's 6,810-row test
checks result classes and limits without a complete target record oracle.

proof/mid.rs and verify.py adapt the first packet's MIT Rust types,
builder, tests and ELF extraction. The probe selects the +0x7c0 vector,
uses checked multiplication and tests copies 4/5 with the actual crate's
tick_size and build_for_user. Only Rust host tests link doubles for the
pair, metadata and insert boundaries. The optimized rlib leaves read_pair,
get_tick and write external. No Cargo graph changes.

## Observations

| Candidate FDE, exclusive end | Caller / E8 | Shared placement peer | Raw equal | Non-RELA equal |
|---|---|---|---:|---:|
| 0x23e3b40..0x23e3f33 | 0x2c3f5e0 / 0x2c40f74 | 0x58f4c70 | 931/1011 | 927/927 |
| 0x23e3f40..0x23e4333 | 0x2bf8d70 / 0x2bf92e2 | 0x58f5450 | 931/1011 | 927/927 |

At +0x1f5 MUL sets overflow. SETO CL saves it before CMP RAX,1 and ADC
RAX,0 enforce a minimum of one. TEST CL,CL and JNE skip MOV RSI,RAX on
overflow, retaining all ones. The registered saturating_mul then max
expression gave 1,006 bytes. An overflowing_mul with explicit selection
gave 1,010 and CMOVNE. Mapping the minimum over checked_mul and defaulting
to u64::MAX reproduced the 1,011-byte sequence. These forms agree on the
numeric result. Original source syntax remains unknown.

Across all six bodies, RDX passes through RBP and [rsp+0x20] to R11.
The MOVUPS pair and two DWORD moves copy 16+4 bytes from [r11] and
[r11+16] to stack +0xf8 and +0x108. LEA supplies stack +0x30 to insert,
giving record +0xc8..+0xdb immediately before the source byte. See
offline.log for each VA. Calling this field user is an inference.

## Comparison and limits

verify.py parses actual .eh_frame records, decodes incoming E8s and
checks complete linear decoding and local branch destinations in both
builders. Each compiler STT_FUNC has one equal same-size FDE outside its
21 four-byte ELF RELA fields. For each field it checks the signed
displacement S+A-P directly without writing code. Shared S values come
from corresponding disjoint registered peers, accounting for the five
extra bytes. The three different calls use independent edges at 0x23fdb90
(pair), 0x23ea5fa (tick) and 0x23ea90b (insert), with a second insert
edge at 0x23e27a2. All 42 fields agree. Four bytes per body already
agree by coincidence within those fields. The log records compiler hex,
ELF offsets, numeric types, addends, symbols, destinations and helper
sizes/hashes. Two in-memory target corruptions per body flip SETO's
ModRM at +0x1fa and the insert displacement at +0x388. Both must fail
the same comparator for distinct reasons.

CIE personality, FDE links and LSDA bytes are checked separately.
Constants, GOT relative entries, resume PLT and target panic location
are checked. The local Location differs and vtable comparison covers
size/alignment only. Local drop is 337 versus 842 bytes. Pair, tick
and insert wrappers are six bytes versus 650, 507 and 19,413. Their
implementations, panic runtime, noncanonical bool inputs in the probe,
live insertion and whole ELF equivalence remain open. No registry or
gate change. These two rows are candidates for coordinator review.

## Evidence

Change types: non-ui

Test results: On the base above with these changes, make doctor and
make verify passed during baseline inspection. The focused checks below
passed. Each configuration builds twice with six tests per run including
1,121 insert and six missing-pair rows, metadata panic, clock/layout and
20 single-byte user patterns. Cargo separately passed two unit and five
adversarial tests. No full integration suite run.

Offline logs: offline.log and cargo.log (Cargo stdout without blank lines or elapsed time).
Run from the root with Python 3.12, Capstone 5.0.7 and pyelftools 0.32.
The verifier invokes rustc +1.95.0 --edition 2024 with and without
--cfg wide, first --test and then --crate-type rlib -Ccodegen-units=256
-Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Csave-temps
-Cllvm-args=-inline-threshold=250 in temporary directories under work.

```bash
set -eo pipefail
p=research/work-items/RE-006-node115-part-orderbook-07-proof
s=src/node115-mid-market-order-builder
mkdir -p work
make doctor
make verify
rustfmt +1.95.0 --edition 2024 --check "$s/proof/mid.rs"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/cargo07 -- --test-threads=1 | sed -E '/^$/d; /^test result:/s/; finished in .*//' >work/cargo07.log
cmp work/cargo07.log "$p/cargo.log"
python3 "$p/verify.py" >work/replay07
cmp work/replay07 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
