# RE-002 · Tokio timer, registration and handle drops

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only static observations and offline compiler outputs are used.

## Result

All 106 selected complete FDEs match without masks. Their
8,728 matching bytes before placement increase to 10,789.
The 99 new intervals contribute 10,005 bytes. The seven prior
intervals contribute 784. The [report](linked-comparison.json)
retains all 685 full-shape trials including 570 rejections,
[unlinked sections](unlinked-code.bin), every prior candidate
pointer and hash, all fields and control hashes. Nine matches were
already exact in the pinned registry and receive no further credit.

| Compiler drop form | Bytes | FDEs of this length | Exact | New | Upgraded |
| --- | ---: | ---: | ---: | ---: | ---: |
| Scheduler handle | 43 | 422 | 49 | 40 | 2 |
| Option of runtime Timer | 136 | 125 | 35 | 30 | 3 |
| I/O Registration | 145 | 138 | 31 | 29 | 2 |

* The [listen-bind](../RE-012-node115-listen-bind/) 210-byte
  candidates at 0x2abc7e0, 0x2ca0790 and 0x5a52490 and the 144-byte
  [stream](../RE-012-node115-tcp-stream-polls/) and
  [client](../RE-012-node115-tcp-client/) candidates at 0x4783c50
  and 0x5a518e0 remain length failures. This replay supplies new
  complete sections for those five same IDs. It checks the full
  rejected images before comparison. The reported raw counts refer
  to the new sections.
* At 0x2ab55b0 and 0x5a4f0e0 the original 43-byte images from
  [blocking handoff](../RE-001-node115-foundation-blocking-handoff/)
  and [client deadlines](../RE-012-node115-client-deadlines/) already
  agree with the new unlinked section. Both still need two fields.
* The [offline log](offline.log) retains both replay hashes and
  the [verifier](verify.py) results. See [linked-code.bin](linked-code.bin)
  for the final images in ascending address order.

## Method and limits

* The [probe](probe/src/main.rs) retains public Tokio 1.53.1 APIs
  including timeout, Sleep and TcpStream cleanup. The unit with the
  three complete Rust core drop functions comes from ThinLTO with
  Rust 1.95.0, release overflow checks and tikv-jemallocator 0.6.0.
  Locked dependencies retain upstream terms. This packet replays
  two existing independent Cargo target directories.
* Resolve six GOT entries by their unique R_X86_64_RELATIVE addends
  and independently matched disjoint destination bodies from the
  pinned registry. The two earlier Timer matches at 0x5cef850 and
  0x5cf1d70 confirm the scheduler Arc order and unwind continuation.
  The PollEvented body at 0x4781080 confirms the Registration Arc.
  Every shared symbol resolves consistently across all three forms.
* Predict all fields before comparing candidates. The local handle
  call takes the nearest preceding entry from the fixed handle
  address list. The first entry serves as a fallback for earlier
  negative trials. The independent checker reconstructs the list
  from all exact 43-byte trials before checking any longer body.
  This layout hypothesis and the helper roles were selected on
  this binary. No measured call operand is a prediction input.
* Check all complete GNU readelf FDEs in text with the three lengths.
  Capstone checks the instruction operands for every accepted field.
  Shifting all 530 fields individually by eight changes 544 bytes.
  All 3,240 alternative handle and Arc choices fail with 11,779
  changes. All 10,789 single-bit controls fail.
* Evidence is byte identity for the specified intervals. Different
  Rust types can compile to identical glue, particularly the two
  runtime handle forms. Exact types, the original build graph,
  upstream version uniqueness and whole-library equivalence remain
  unestablished. Other FDE lengths are outside this comparison.

## Offline replay

Use the repository root with cached locked crates, Rust 1.95.0,
Python 3.14, pyelftools 0.33, Capstone 5.0.7 and GNU readelf.
The registry and earlier compiler bodies come from the pinned
pre-upgrade revision.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-runtime-drops-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
old=$(mktemp -d)
git show "$base:research/byte-windows.json" > "$old/windows.json"
git archive "$base" \
    research/work-items/RE-001-node115-foundation-blocking-handoff/rebuilt.hex \
    research/work-items/RE-012-node115-client-deadlines/rebuilt.hex \
    research/work-items/RE-012-node115-listen-bind/rebuilt.hex \
    research/work-items/RE-012-node115-tcp-client/rebuilt.hex \
    research/work-items/RE-012-node115-tcp-stream-polls/rebuilt.hex | tar -x -C "$old"
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
      --manifest-path "$p/probe/Cargo.toml" --release --offline --locked -j1 \
      --target x86_64-unknown-linux-gnu
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old" \
      --target-dir "$w/x86_64-unknown-linux-gnu/release/deps"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
