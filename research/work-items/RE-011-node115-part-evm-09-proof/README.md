# RE-011 #3918 · EVM map-form ReadPrecompileResult values

Linux x86-64 #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f9da05f51bbdb6ffc24375b003743eac78660f8a` plus the accompanying
MIT changes in src/node115-read-precompile-result/src/{lib,mapped}.rs and
this packet. No new dependencies, gates or coverage rows.

## Evidence

Change types: non-ui

Test results: On x86_64-unknown-linux-gnu with rustc 1.95.0 (59807616e),
Capstone 5.0.7 and pyelftools 0.32, all six crate tests and 1,028 differential
cases passed. The baseline make doctor succeeded (analysis ready, exact
rebuild incomplete). Baseline make verify passed artifact and import checks
then failed verify_packets on the digest of src/node115-agent-erase-state/nonce.rs.
That file is outside this change. No full suite or hosted CI claim.

Proof of change: The dependency-free crate's lib.rs already maps keys and
models bytes and string writing. envelope.rs writes results including bare
unit names. Neither unit consumes a map value. The archive-block wire model
elsewhere derives Deserialize. The RE-009-node115-archive-block-payloads
packet identifies the table and Ok fields. This adds a direct operation on
the existing key kind and checks exactly what a malformed unit value consumes
and reports. The test chains a truncated fixstr marker, nil and EOF.

Runtime logs: offline.txt contains the static target checks, Rust object
excerpt, control rows and digest of the complete comparison. tests.txt contains
the passing test lines. Run from the repository root with the FDE index present.

```sh
set -eo pipefail
p=research/work-items/RE-011-node115-part-evm-09-proof
s=src/node115-read-precompile-result
mkdir -p work/evm09
make doctor >work/evm09/doctor 2>&1
# Run make verify separately to reproduce the independent baseline failure.
cargo +1.95.0 test -j2 --offline --locked --manifest-path $s/Cargo.toml --target-dir work/evm09/test
python3 $p/verify.py >work/evm09/replay
cmp $p/offline.txt work/evm09/replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Observations

The seed list is empty. Catalogue windows 0x2692850 and 0x2692a20 already
match all 452 and 161 bytes. The caller node115-p02-decode-2692070 matches
474/490 raw and 474/474 outside relocations. Its four differing fields at
decimal offsets 24, 51, 73 and 402 resolve in the target to the key decoder,
registered switch node115-decoder-switch-5f2a08, Ok helper and error data
0x644b120 respectively. The enclosing 0x17b0ce0 matches 510/549 raw.
These counts describe existing records. No relocation was applied here.

The verifier reads seven PC-relative FDE starts and ranges from .eh_frame,
cross-checks the index, decodes complete extents and checks direct visitor
branches. At 0x27b429f and 0x27b42a6 the caller loads ReadPrecompileResult
and pool 0x64373c8 before calling 0x17b0ce0. The one-entry map path calls
0x2692070 at 0x17b0d4a. The visitor calls 0x18e9330 which references both
name visitors. Starting just after this call with the successful word
9 + 256 * tag, the trace follows the signed table through 119 distinct
instructions across all cases. Tag zero calls 0x19abd80 with edx zero.
Tags 1, 2 and 3 reach separate loads and return that tag only for nil.
Nonempty reads advance +0x10 and decrement +0x18 even on mismatch.
A mismatch writes result 4, error 2, marker class and a further byte.
Empty input writes result 4, error 0 without advancing.

## Interpretation and bounds

The Rust API treats only fixints, fixmaps, fixarrays and fixstr as having
inline data. It excludes incidental register bytes, EOF padding and native
error pointers. Negative fixints retain the raw byte. The probe uses existing
name matching and visitor words, checks suffix preservation and compares
all four tags over 256 markers followed by c0 7e plus empty input. Rows give
visitor word, decimal marker (256 means EOF), bytes consumed and outcome.
Changing nil to reserved c1 gives 4/2/193 for every unit. A bare unit key
uses another path. OkFields delegates all further parsing to the caller.

The static evaluator covers reachable post-success branches only. It models
flags used by these comparisons and skips epilogue pops. No captured code
runs. Only independently built Rust executes. The optimized library build
uses -Clink-dead-code to retain the public method for inspection. Its 137
bytes have no ELF text relocations or helper calls. The probe links the
same rlib. This proves bounded behavior, with no ABI, native byte identity,
error formatting, unwind, key failure or full archive decoding claim.
