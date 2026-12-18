# RE-005 #3912 · Compact JSON for SetBole

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Does the nested DD payload in the compact global vote
have a distinct, reproducible serializer?

## Evidence

The VoteGlobalAction writer at 0x53affb0 calls 0x5124550 at 0x53b0360.
The tagged writer calls 0x53ac3c0 at 0x512465b. This packet measures
the FDE [0x53ac3c0, 0x53adbae) against the complete compiled SetBole
symbol and section. Its 18 dispatch offsets at 0x922a5c, 44 literal
operands, 14 CFI rows and absent LSDA agree. The comparison gives
5,571/6,126 raw and 5,482/5,482 fixed bytes. Exclude only the four-byte
compiler RELA fields (addend -4, zero in the object). The 46 PC32 fields
include the table, literals and location 0x64a80d8 at ser.rs line 747
column 42. The build prefix differs. The two GOTPCREL slots reference
memcpy and the panic routine. The 113 PLT32 calls select 16 destinations.

[The comparison](census.json) binds 112 direct sites to helpers matching
outside their own relocations. The Address entry at 0x506d150 differs
(569 compiled bytes versus 418 target). One symbol for optional words
maps to two 35-byte helpers, 0x5438050 for ubgln and ubuln and 0x5438d60
for c, b, s, ub and us. Both resolve the same four operands, including
the conditional tail to the matching 576-byte 0x5083710. Only the
first-party SetBole writer receives credit. Neither twin is counted.
Nested operands beyond those checks, address serialization, original
types, final placement and integrated behavior remain open.

## Model and controls

build.sh extracts the repository's MIT serializer model. In scratch
it applies the optional decimal string and nonzero word choices from
RE-005-i3912-bole-limit-fields. For Pmv, Pma, Pmu and Mbs it uses Index
as a word wrapper. At 0x53acfaa the node loads the payload from +8
just before calling the integer writer at 0x50fc010. Plain u64 loads
early and yields 6,141 bytes. NonZeroU64 for those four arms gives the
right length but differs at 17 fixed bytes. Unvalidated of u64 also
matches. Original types remain ambiguous. No shared model edit follows.

The probe keeps string contents out of line in a temporary serde_json
1.0.154 copy. Eleven sites bind 0x50a3510. Resolve local definitions
before external ones, compare full symbols within each build and omit
the variable .llvm suffix in recorded helper names. Two fresh builds
agree. The verifier rejects truncation, extension and one bit flipped
at each byte, including relocated destinations. [Raw output](offline.log)
includes controls. [bodies.bin](bodies.bin) holds the compiled section.

## Replay

Use Bash, Python 3.12, pyelftools, Capstone, binutils and Rust 1.95.0.
The build uses the locked serializer dependencies offline, ThinLTO,
four probe units and both inlining thresholds at 320. No probe is run.
From the repository root use fresh output directories.

```bash
p=research/work-items/RE-005-i3912-set-bole-compact
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build -j3 --release --offline --locked --target x86_64-unknown-linux-gnu -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --target-dir work/vdeps28
for i in a b; do
    bash "$p/build.sh" "$PWD/work/vdeps28" "$PWD/work/sbtest28$i"
done
python3 -B "$p/census.py" work/sbtest28{a,b} >work/bole-compact.log
diff -u "$p/offline.log" work/bole-compact.log
objdump -d -Mintel --start-address=0x53ac3c0 --stop-address=0x53adbae artifacts/node/115/hl-node
```

Capture used --record and then a separate --register replay using the
repository shard helper. No change to acceptance gates.
