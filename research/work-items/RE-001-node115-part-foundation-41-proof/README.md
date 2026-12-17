# RE-001 #3906 foundation 41 — owned selector normal returns

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust under `src/node115-numeric-selector/owned`. The existing
no_std library returns borrowed CopySource and its synthetic probe writes
four complete words. Its source and manifests are pinned by
`tests/test_numeric_selector115_rust.py`. The new no_std crate depends directly
on that library and Rust alloc. Its example uses std for offline I/O.
No upstream Cargo graph is inferred.

## Evidence

Change types: non-ui

Proof of change: The owned result survives inversion of every source byte.
The new writer preserves caller bytes 2..8 and, for numeric results, 16..32.
The verifier extracts width, offset and source of each store from both copy
exits and both numeric paths. It checks the complete 32-byte prefix against
two different initial fills for every case. The example verifies nonempty
pointer identity against the live Box and disjointness from the input before
zeroing that address alone for comparison. Empty pointer 1 stays unmasked.

Observed in the authenticated ELF and exported in offline.txt:

- Calls at 0x2c6fa2d and 0x2c6fddd reach 0x46aa760 and test the low word
  against 0x1a2. The actual selector FDE ends at 0x46aab78 (1,048 bytes,
  269 instructions). All direct jump destinations land on decoded boundaries.
- RBX holds input length. Zero branches at 0x46aa77a straight to 0x46aa857
  with R14=1. Nonempty copy paths pass length to slot 0x64df480, preserve
  the result in R14, then pass destination, source and length to memcpy
  via 0x64df508. Stores at 0x46aa807 and 0x46aa857 write tag 0x68 and
  RBX/R14/RBX at offsets 8/16/24. The special zero store at 0x46aa86a
  and RCX store at 0x46aab3f share the numeric tag store at 0x46aa872.
- The relative relocation for 0x64df480 leads to FDE 0x6355830..0x63558f2.
  Its unsigned above-4096 branch motivates three added X-filled fallback
  inputs of lengths 4095, 4096 and 4097. These check copy semantics across
  the gate, without claiming matching allocator internals.

Inference and limits: normal allocation and memcpy contracts, valid slices,
disjoint caller storage and ordinary register preservation. The Box models
ownership. Its drop, address and allocator do not establish native lifecycle,
failure paths, original enum ABI or caller lookup. Prefix bytes outside stores
are preserved from initialized test storage, with no assertion that native
padding has defined values. Input classification reuses the static RE-001
numeric-selector equation and RE-014 authenticated parameter/table extraction.
No target execution, compiler identity, new registrable byte window or gate.
The coordinator can track 0x46aa760 as a semantic candidate only.

Runtime logs: offline.txt contains the raw focused disassembly, FDE details,
xref calls, samples, totals and rejection of an in-memory change of the
second +24 displacement to +16 after authentication. This mutation tests
store agreement independently of the digest check.

Test results: replay from repository root on Linux AMD64 with Python 3,
Capstone 5.0.7 and Rust 1.95.0. The base revision is recorded in base.txt.
The existing three Rust tests and the release comparison passed. The
existing Python regression suite passed five checks and skipped its optional
historical compiler replay without an explicit compiler path.

```sh
p=research/work-items/RE-001-node115-part-foundation-41-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-numeric-selector/Cargo.toml --target-dir work/41-target
cargo +1.95.0 fmt --manifest-path src/node115-numeric-selector/owned/Cargo.toml --check
python3 -m unittest discover -s tests -p test_numeric_selector115_rust.py -v
python3 "$p/verify.py" > work/41-replay.txt
cmp "$p/offline.txt" work/41-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
