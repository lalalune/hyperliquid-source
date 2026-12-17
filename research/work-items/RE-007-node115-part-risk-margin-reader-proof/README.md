# RE-007 #3916 · Second MarginTable snapshot reader

Component risk, Linux x86-64 node #115, ELF VAs in artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 1b157f6da57ee103d6ebe0dab58b7fa07f735f00 plus this change.

## Evidence

- Change types: non-ui
- Proof of change: one additional complete FDE candidate [0x4d72020,0x4d72075).
  The prior reader packet rejected it as a substitute for 0x38b6670. That
  rejection stands. The new comparison binds its own caller and visitor.
  records.json and reader.bin retain both hashes and the unplaced Rust body.
- Test results: two equal clean builds, 77/85 raw bytes and 77/77 outside
  RELA. Three rejected target mutations. Four release tests pass.
- Runtime logs: offline.log contains verifier and test stdout, including
  static disassembly and tool versions. No captured code ran.

From the repository root with the pinned local dependencies:

```sh
p=research/work-items/RE-007-node115-part-risk-margin-reader-proof
python3 "$p/verify.py"
cargo +1.95.0 test -j2 --release --offline --locked --manifest-path src/node115-risk-margin-reader/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier reuses the RE-007-i3916-risk-margin-reader Cargo extraction
function with two jobs, temporary Cargo homes and targets in work/, v0
mangling, the crate lockfile and release profile (opt 3, overflow checks,
16 codegen units, LTO off). Record names are demangled to omit crate
disambiguators. Use --write to regenerate the object and JSON.

## Observations

Decoded .eh_frame ranges and full linear instruction boundaries place
0x49c3ed0 in 0x49c3770. It calls the 25-instruction reader. Its PLT32
at +19 resolves to 0x4b79c70, distinct from 0x3349dc0. Both error
description loads at 0x4b7a5e7 and 0x4b7afc7 address 0x6499b08, a
RELATIVE pointer to the 39-byte MarginTableSerde expectation at 0x910a10.
The reader compares zero against the first stack word. JNO selects
conversion except for the signed minimum, which forwards the error
payload and skips conversion. GOTPCREL at +70 selects 0x64e4ce8,
RELATIVE to the same 0x3896d80 converter as the first reader.
Only those two four-byte fields (both addend -4) are excluded.
Changing either displacement or flipping JNO to JO fails comparison.

The visitor's length-16 branch at 0x4b7a2ce reaches PCMPEQB against
collateral_token at 0x456030. PMOVMSKB and CMP require all sixteen
matches for tag 2. A mismatch selects tag 3. The added named-map test
reads u64::MAX, changes each key byte independently and observes default
zero, then rejects a truncated integer.

## Interpretation and limits

This supports a second instantiation of read_table in the crate's sole
Rust unit. It combines rmp-serde 1.3.0 and serde 1.0.229 with the local
node115-risk-margin-table-serde model. read_wire omits conversion.
convert delegates to from_parts, which links wire neighbours before
deduplication and models small versus large storage. No new identity
claim for those helpers, caller, visitor, allocator, unwind or linked
ELF. The default and truncation outcomes are Rust observations. The
target evidence here establishes key discrimination only for that test.
No gate change. Next trace tag 3 through unknown-value consumption and
the absent collateral default.
