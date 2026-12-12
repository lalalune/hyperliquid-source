# RE-002 · rmp-serde writer selection

[109 previously registered serializer FDEs](linked-code.bin) match all 19,778 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. They improve on the original 18,784 equal bytes by 994 bytes. The [report](linked-comparison.json) gives the complete comparison, including [ten rejected predictions](rejected-code.bin) and three callers for which no independent witness was found.

| Prior source | Exact functions | Rejected | No reference |
| --- | ---: | ---: | ---: |
| [JSON monomorphs](../RE-002-node115-rmp-serde-json-monomorph-census/) | 75 | 3 | 0 |
| [Wave 20 A](../RE-005-node115-wave20-rmp-serde-a-census/) | 34 | 7 | 3 |

## Independent evidence

Take the 122 rmp-serde source sections whose only external operations are selected MessagePack writers and imports in those two cohorts. Compile the unmodified harnesses under their original locks. Check every selected section's extent and original source hash. Equal unplaced bodies can correspond to different writers. Choosing the physically closest callee for each operation only matches 27 callers, with 310 unequal bytes over the 119 testable functions.

The [encoder packet](../RE-002-node115-rmp-encode-link/) supplies raw matching implementations of write_map_len, write_array_len, write_str and write_uint. Eleven compiler-identified PLT32 fields in other matched serializer shapes point to one more 626-byte write_uint candidate at `3d517e0`. This is a call-target inference. Its body remains uncredited.

Clear all 122 measured FDEs before searching for outside references. Look for other callers using exactly one helper per operation. There are six distinct combinations supported by at least three complete external examples each. For each combination the report retains three examples with instruction boundaries verified from the start of the corresponding FDE. Between 19 and 188 outside functions exhibit each combination in the raw branch scan.

To select a combination for a serializer, find an outside FDE calling both the serializer and a known writer. Check both branches by decoding from the outside FDE's start with Capstone. Prefer the smallest distance between the two sites. Apply that single combination to the whole serializer. Only then compare the predicted displacements against the measured code. All 257 PLT32 and 27 GOTPCREL fields in the accepted cohort match without masks. Shifting each destination by eight bytes rejects all 109 with 294 unequal bytes.

The same prediction leaves 43 differences in the other ten tested bodies. They occupy 2,616 bytes and remain in the rejected archive. The three unsupported Wave 20 A callers at `2296fa0`, `41d06f0` and `5320130` receive no proposed placement. These results do not identify the historical Rust graph or settle all serializer variants.

## Offline replay

Use Rust 1.95.0, Python 3.14 with pyelftools 0.33 and Capstone 5.0.7. The cited packets retain source locks, licensed harnesses and earlier comparisons. Run from the checkout root with the locked dependencies available locally.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-rmp-serializer-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rmp-serializer.XXXXXXXX")
target=x86_64-unknown-linux-gnu
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j2 \
  --manifest-path research/work-items/RE-005-node115-wave20-rmp-serde-a-census/harness/Cargo.toml \
  --target "$target" --target-dir "$tmp/enc"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --offline --locked --release -j2 \
  --manifest-path "$r-rmp-serde-json-monomorph-census/harness/Cargo.toml" \
  --target "$target" --target-dir "$tmp/json"
python3 -B "$packet/rebuild.py" "$tmp/enc/$target/release/deps" "$tmp/json/$target/release/deps"
```

Two independently built target directories reproduced all three outputs.

```text
b17e333464b701115a3d930019a73649b50ef850b520b09390dd7c9c6aedebc8  linked-code.bin
19eaba18113090a5a15e6570e5ad1acae04d21103cea349fb603b55cc75b6662  rejected-code.bin
e41f51d2e6826508556376ecabbdf4a9b854f27f9f5c5b05f78818c032a9db61  linked-comparison.json
```

## Integrating the mixed Wave 20 records

For RE-002 the earlier consolidation replay stopped at
`AssertionError: registered Wave-20 windows differ from the merge plan`.
It covered rmp 0.8.14 encoders. It omitted the rmp-serde 1.3.0 serializers,
three further sets of Rust collection functions and three Tokio cleanup methods.
The replay now checks the archive and each input hash, length, control and
output hash for those groups. It reproduces 34 serializer FDEs (9,411 bytes),
five further [shared-call FDEs](../RE-002-node115-rmp-shared-link/) (1,083 bytes),
27 [deque cleanups](../RE-002-node115-wave20-deque-cleanup-link/),
209 [Vec cleanup](../RE-002-node115-wave20-vec-cleanup-link/), 144
[drop loops](../RE-002-node115-wave20-drop-loop-link/) and three
[Tokio](../RE-002-node115-tokio-runtime-link/) FDEs. The baseline census,
priority order and skip decisions are unchanged.

```text
$ python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
VERIFY OK: 8489 merged / 2745892 B, 839 skipped / 311717 B
```
