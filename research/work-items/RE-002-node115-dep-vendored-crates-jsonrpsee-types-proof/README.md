# RE-002 #3929 · jsonrpsee-types positional parameter readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `eaaf1086bdb50388144b27258334bf68aa187587`. Scope is foundation,
vendored-crates, and the immediate native caller boundary.

## Evidence

- Change types: non-ui
- Proof of change: [Static verifier](verify.py) connects the two source coordinates to 14 containing FDEs and checks 30 direct calls into eight readers. The same-length corruption redirects an actual call to a different reader and fails the order check after decoding.
- Runtime logs: [Static results and archive comparisons](offline.log) and [public Rust probe](public.log). Only the independently built probe ran.
- Test results: Both logs reproduced with the commands below on Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0 (59807616e). No captured execution.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) agree with
the single unversioned params.rs path. The reported file offset 0x44e5b0
starts at z_vendor. Four R_X86_64_RELATIVE addends point to the full 67-byte
path at 0x44e593. Two distinct pairs of records encode 183:31 and 194:18.
Only 0x173f540 uses the first pair among the decoded LEAs. The other 13
FDEs use the second pair. 0x2d0bee0 contains two references to each line
and two references to the invalid-prefix format. There are 30 location
loads and 15 format references in these FDEs. Each location goes into r8
before a call via 0x64df670 resolving to 0x16806c0 (slice_error_fail).
The formatting slot 0x64df6e8 resolves to 0x141e3a0.

The eight readers beginning at 0x2d0f2e0 through 0x2d10a60 compare comma
and opening bracket with a shared branch target, then test closing bracket.
Their first four direct calls in address order identify eight distinct
decoder targets followed by common helpers 0x2d10f30, 0x2d10d80 and
0x25fa840. This corroborates the six required readers and error helpers in
[RE-011 batch 8](../RE-011-node115-evm-rpc-identity-batch-8/README.md).
The two further readers call 0x1d6c2c0 and 0x1d6c700 respectively.

Of 18 direct callers, four pass the same stack cursor address in rsi to
0x2d0f8f0 and 0x2d0f2e0 in that order, comparing result tags against 3
then 4. Two others use 0x2d10310, 0x2d0f2e0 and 0x2d0f5a0 in address
order with the same cursor and compare the last two against 4 then 3.
At 0x2d0f2e0 zero length jumps directly to tag 4. A closing bracket first
clears the cursor. The error path at 0x2d0f45b also clears it. The
successful path writes the trim helper's returned pair and tag 3.

## Interpretation and limits

These branches and the diagnostic support ParamsSequence::next_inner
specializations, including optional handling consistent with the
[storage selector](../RE-011-node115-storage-selector-parse-boundary/README.md).
The locations correspond to dropping the delimiter and slicing at the
stream offset. Even the full lines 173–203 are identical across the three
archives tested. 0.24.7 differs elsewhere in params.rs while 0.26.0 and
0.26.1 agree throughout that file. Neither duplicate location records nor
the two helper families establish separate releases or a fork.

The probe pins the public MIT-licensed 0.26.1 candidate from the
[itoa harness](../RE-002-i3929-jsonrpsee-itoa-census/harness/Cargo.lock)
with serde_json 1.0.154 and itoa 1.0.11. Its u64 reads show an invalid
prefix repeats, a type error exhausts the sequence and null permits
another optional read. These are public-source results only. Private
decoder semantics, original features, lock, flags and local changes remain
unknown. The scan covers seven-byte RIP-relative LEAs and E8 calls, checks
actual CIE/FDE fields, complete linear instruction boundaries and internal
direct jump destinations. It does not establish path feasibility, indirect
call coverage or whole-function source identity. No relocation masks,
new registerable windows, byte credit or gate changes.

## Replay from repository root

Use the authenticated FDE index. The static verifier alone runs without
archives by omitting --sources. To populate missing public inputs once,
use the locked Cargo fetch and checksum-checked archives below.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-jsonrpsee-types-proof
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
for v in 0.24.7 0.26.0 0.26.1; do
  curl -fsSL "https://static.crates.io/crates/jsonrpsee-types/jsonrpsee-types-$v.crate" -o "work/j$v.crate"
done
```

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-jsonrpsee-types-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --sources >work/jlog
diff -u "$p/offline.log" work/jlog
CARGO_TARGET_DIR=$PWD/work/jbuild cargo +1.95.0 run --offline --locked -q -j2 --manifest-path "$p/Cargo.toml" >work/jout
diff -u "$p/public.log" work/jout
```
