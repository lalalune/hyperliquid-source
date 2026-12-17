# RE-010 #3914 | Token registration duplicate-name scan, Linux x86-64 #115

Worker part-l1-shared-05. Static artifact `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf` plus the
`src/node115-token-id` tree `467df4ec630fbc72308b7099aee42afee3f39c5f`.
Boat auto-sync failed on missing Git history (including 228cb25594bd9b610dcef91aa7acd37b35e4c0d1).
The base crate tree matched origin/main at 1ea8993f74015a72e62f4db038bac89fd5754044.
Neither catalogue covered the scan start. The local seed list was empty.

## Scope and observations

[The derivation packet](../RE-005-node115-token-id-derivation/README.md)
left the early return at 0x3c48f04 open. Its Rust registry had no existing-name
input. The new register_with_names supplies this gate and then calls the original
register. lib.rs still encodes the pair, keccak.rs absorbs and finalizes through
the local permutation-adapter pointing at node115-sponge-permutation/lib.rs.
The new name-gate crate depends only on its parent via path. Bridge and EVM use the hash API.

* In caller FDE [0x3c48b40,0x3c49212), 0x3c48ec1 reads state+0x28.
  Nonzero byte +0x358 jumps to the unsigned 99998 limit. Otherwise the
  iterator spans [state[+0x20], state[+0x20] + count * 0x158). RSI/RDX
  receive the spec pointer and length from stack +0x18/+0x20. The direct
  call at 0x3c48f04 targets 0x3d2a6b0. Zero AL rejoins the limit.
  A hit writes tag 0xee and uses the shared stores at 0x3c48c8f for the
  43 bytes at 0x7bc106. This path precedes hashing and id insertion.
* The helper compares cursor and end before reading a record. Length at
  +0x40 filters calls to bcmp on bytes at the pointer at +0x38. Mismatch
  advances 344 bytes. Equality sets AL and stores the following cursor.
  Exhaustion returns zero. The empty path skips cursor writeback.
  comparison.txt includes full helper disassembly, caller excerpts, FDE and
  branch checks, tool versions and hashes. Only caller-local call xrefs
  were checked. No global uniqueness assumption.

## Comparison and limits

Candidate for coordinator registration in l1-shared is name-gate/src/lib.rs has_token_name,
[0x3d2a6b0,0x3d2a72a), FDE 0xe5959c. One complete 122-byte function.
Raw object differs at offsets 35 through 38 only. Resolve the sole
R_X86_64_GOTPCREL using the independently checked bcmp GLOB_DAT slot
0x64df9f8, addend -4 and relocation place 0x3d2a6d3. All 122 bytes
agree after placement. Zero raw-equal objects, one relocation-resolved
match, no masks. Flipping the stride or GOT displacement separately in
copies of target bytes produces one mismatch each.

The borrowed name and opaque record fields are a Rust projection inferred
from access patterns. No native ownership or UTF-8 validation is established.
The tests use synthetic slices, including repeated fillers at the count limit.
They check byte equality, cursor position, flag bypass, precedence over the
index and id gates and unchanged membership on rejection. Caller code is
a behavioral reconstruction only. Earlier decimals, first-token, canonical
name and deployer checks, record append, full container, unwind and whole
node identity remain open. No captured execution or gate changes.

## Replay from repository root

Base make doctor and make verify passed. An initial in-place edit failed make verify on the RE-005 README digest. The parent crate files are pinned by that packet, so they were restored unchanged and the scan was rebuilt separately. Use the following commands for the
offline comparison and release tests (stdout in comparison.txt and tests.txt,
with trailing blank line trimmed from the latter).

```sh
set -e
P=research/work-items/RE-010-node115-part-l1-shared-05-proof
mkdir -p work/part05
python3 "$P/verify.py" > work/part05/replay.txt
cmp "$P/comparison.txt" work/part05/replay.txt
for crate in src/node115-token-id/name-gate src/node115-token-id src/node115-token-id/permutation-adapter; do
    echo "$crate"
    cargo +1.95.0 test -j2 --offline --locked --release --manifest-path "$crate/Cargo.toml" --target-dir work/part05/tests -- --test-threads=1
done
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
