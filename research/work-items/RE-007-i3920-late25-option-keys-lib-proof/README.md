# RE-007 #3920 · dex-registry selector 6

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned base `09bf261800fdc7f994a4165cc7a2968f48cd5aab`. Shared checkout observed
at `40424643cc86952f4562ce63590573c95ee25cf4` on inspection and
`ab5ab1cd752a69267468105365b65860bedcd530` during testing. The crate,
prior i3926 packet and shard were unchanged across the assigned base and
that later revision. Local addition in
`src/node115-dex-registry-l1map-option-keys/l/src/keys.rs`.

## Observations

The three direct calls previously identified by RE-007-i3926 share a
selector and post-collection filter. RCX selects a signed dword offset
relative to the jump table. Entry 6 loads +0x6c8. NEG overflows only on
the high-bit-only word, taking the tree path. Otherwise the caller uses
+0x6d0 as base, +0x6d8 as head and +0x6e0 as length. Empty, contiguous
and wrapped paths converge on two ranges scaled by 184 and discriminator
2. Each collector stores 1 followed by the row key, including the first
element. The mode byte comes from DL and is saved in BPL.

| Caller | Table | Collection site | Mode 3 destination | Mode 4 destination |
|---|---|---|---|---|
| 0x2c37ee0 | 0x60a78c | 0x2c38992 | 0x2a83ef0 | 0x2a88380 |
| 0x5589950 | 0x926bd0 | 0x558a3c7 | 0x55806e0 | 0x55883a0 |
| 0x558a600 | 0x926bec | 0x558b0a0 | 0x5580d10 | 0x5588670 |

Below 2 the result goes to cleanup. The unsigned comparison of mode
minus 3 against 2 selects 3 and 4. Both loops bypass a tag-zero indexed
lookup, preserve the key and XOR the tag with 1. The resulting argument
triple is (key, 0, key) in RCX/R8/R9 or RDX/RCX/R8 respectively.
For the remaining bytes, selector 6 differs from 4, so a nonzero tag
byte branches directly to the 16-byte advance before testing the key.
Zero keys therefore reach both direct routes. Mode 3 checks a returned
word against 0x1a2 and has additional result handling.

## Interpretation and limits

`key_calls` projects the ordered direct arguments assuming normal returns
and complete traversal. It snapshots before filtering. The tree test
drops the map before consuming the result. The wrapped deque test uses
duplicate and extreme keys as iterator controls without assuming that
the registry permits duplicate insertion. All 256 byte values exercise
the comparisons. Valid upstream modes, selector names, helper effects,
error handling and concrete value types remain open. Tag-zero paths in
other selectors can carry a meaningful second word. The existing
Option representation suffices for this tag-one producer only. No
caller byte match, full component gate or target execution is claimed.

## Evidence

Change types: non-ui

Test results: macOS arm64, rustc 1.95.0, Python 3.12, pyelftools and
Capstone 5.0.7. Run from the repository root with work/ present.

```sh
P=research/work-items/RE-007-i3920-late25-option-keys-lib-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
TMPDIR="$PWD/work" CARGO_TARGET_DIR="$PWD/work/target" cargo +1.95.0 test --workspace --offline --locked -j1 --manifest-path src/node115-dex-registry-l1map-option-keys/Cargo.toml
python3 -B -m unittest tests.test_dex_registry_l1map_option_keys_115.DexRegistryL1MapOptionKeys115Test.test_committed_bodies_compare_with_target tests.test_dex_registry_l1map_option_keys_115.DexRegistryL1MapOptionKeys115Test.test_shard_windows_are_records
```

Two library tests and both prior comparison/shard tests passed. Binary
and doc suites have zero tests. The prior Linux post-ThinLTO rebuild
was not run on the native Mach-O host. The verifier reads prior
`bodies.bin` via the shard from the working directory and tests the
library relative to its own packet, allowing isolated edits during review.

Proof of change: Three selector bindings, six helper edges and three
in-memory JNE to JE mutations rejected at the skip branch. Both 789-byte
collector windows independently hash-check against the shard for source
and target. Of 1,578 bytes, 1,522 match raw. All 56 deltas fall within
eight four-byte call displacements per body. No caller bytes are masked.
The script checks selected instruction sequences and branch destinations,
without resolving all relocations or proving all paths.

Runtime logs: [offline.log](offline.log) records raw offsets, instruction
bytes, edges, controls and the offline library test result.

## Integrated replay

The combined library and caller passed all six Rust workspace tests and
both node #115 verifiers reproduced their original logs. On Linux amd64
the independent baseline also rebuilt the two existing functions with
Rust 1.95.0. The committed body comparison, clean rebuild and shard checks
all passed. The original source inputs are pinned inside the earlier
packet. See linux.log for this command in an offline environment.

    python3 -B -u tests/test_dex_registry_l1map_option_keys_115.py -v
