# RE-009 #3912 · Two JoinHandle polls with modeled task outputs (0x2e4b3d0, 0x2e4b110)

Components storage (0x2e4b3d0) and node-runtime (0x2e4b110), dependency vendored-crates (Tokio). Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two new relocation-qualified windows, each with a layout stand-in output type. No gate change.

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33, Capstone 5 and
rustc 1.95.0 (59807616e). The crates are the locked ones of RE-002-node115-tokio-driver-link/probe;
only the fetch step needs the network on a cold cache.

```sh
set -eu
p=research/work-items/RE-009-i3912-block-read-join-poll
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-node115-tokio-driver-link/probe/Cargo.toml
mkdir -p work
python3 -B "$p/rebuild.py" >work/block-read-join.log
cmp "$p/offline.log" work/block-read-join.log
```

[rebuild.py](rebuild.py) compiles [probe.rs](probe.rs) with the flags of
[RE-011-i3922-simulation-joins](../RE-011-i3922-simulation-joins/README.md) (ThinLTO, 16 units, overflow
checks, -O, save-temps, linker=true; Tokio 1.53.1 and tikv-jemallocator 0.6.0 rlibs) and reuses that packet's
target checks, placement and TLS relaxation helpers. No captured binary or probe is run. --write regenerates
records.json and bodies.bin, --register replays the overlap-checked registration.

## Observations (offline.log, records.json)

* The only direct caller is 0x2a1936f in 0x2a191e0..0x2a195a7, the block-read future whose owner row is
  `db/src/block_reader.rs:27` (RE-001-node115-function-owners). RE-011-i3922-receipt-block-read describes that
  future: it spawns the blocking reader task, maps task tag 3 (join failure) and tag 4 (pending).
* 0x2e4b3d0..0x2e4b532 (354 B) has the shape of the registered eth_call join poll 0x2e4ac30: TLS budget at
  -0x1130, task-table slot +24, coop location 0x64c6648, but it stores Pending as the plain word 4, compares
  the first dword with 4 and copies 0x3e0 (992) bytes. Both drop calls go to 0x2ded1b0.
* The compiled poll for `JoinHandle<Result<Block, ReaderErr>>` agrees on all 299 bytes outside its 13
  relocation fields (299 of 354 raw-equal). Placing the fields, with the initial-exec TLS load relaxed to the
  -0x1130 immediate, reproduces all 354 bytes. Unwind is equal (7 call sites). Among the 124 FDEs of the same
  length only 0x2e4b3d0 passes the masks. Two builds agree.
* Controls: truncation, one changed opcode byte, an omitted field, a changed TLS register and every
  single-reference redirect are rejected. The `--cfg control` build (first field `Option<u32>`, same 992-byte
  output) compiles to 352 bytes (dword Pending stores) and is rejected.
* The drop 0x2ded1b0 (904 B) is not matched: the stand-in drop is 244 bytes (records.json boundaries).

## Second poll: 0x2e4b110 (node/src/evm_kvs.rs)

* Observed: the only direct caller is 0x2ae2ca4 in 0x2ae27c0..0x2ae3cbf, whose owner row is
  `node/src/evm_kvs.rs:17` (component node-runtime). The poll (364 B) has the same
  structure but a one-byte output tag: Pending is the byte 0x46, the 72-byte result is copied inline (no memcpy
  call) and the TLS block is loaded twice. Both drop calls go to 0x2df4850.
* The compiled poll for `JoinHandle<Kv>` agrees on all 306 bytes outside its 13 relocation fields
  (307 of 364 raw-equal, two IE TLS loads relaxed on placement); placement reproduces all 364 bytes, unwind is
  equal and only 0x2e4b110 of 68 same-length FDEs passes. The control (second variant `[u64; 8]`, which
  widens the tag to eight bytes) compiles to 372 bytes and is rejected.
* Inferred: the task output is an enum or Result whose tag takes values 0..0x44 (JoinError 0x45), at least one
  variant has an align-1 first field (one-byte tag) and some variant owns heap data (the pending path drops the
  stack copy). `Kv` is a layout stand-in: its 69 variants, names and payloads are not the original type.
  The drop 0x2df4850 (305 B) is not matched (stand-in 180 B).

## Inferences

* The output is the blocking reader task's `Result<block, reader error>`: tags 0 and 1 belong to the block's
  first word, tag 2 is the reader error, the JoinError takes 3 and Pending 4. The 8-byte tag store requires a
  first field with an 8-byte-aligned payload; `Option<u64>` is the stand-in.
* ReaderErr tags follow 0x2ded1b0: 0 and 1 carry nothing to free (height, limit), 2 drops through the first word
  of a pointed-to object, 3 frees a byte buffer.

## Unknowns

* The real block type and its 984 remaining bytes, the reader error payload types and their names.
  `Block` and `ReaderErr` are layout stand-ins, so the window counts as a modeled-output Tokio instance, not
  as storage source. The relocation destinations come from the linked target (RE-011 method).
