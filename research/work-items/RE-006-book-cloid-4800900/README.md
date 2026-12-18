# RE-006 #3915 · The two shorter Book byte visitors

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 704ffbc082. Does inlining the CloidTracker error as well as
the Spot error account for both outstanding Book byte-sequence extents?

## Evidence

ELF virtual addresses with exclusive ends. Both incoming calls are
at +0xef3 in the previously placed RE-006-book-readers-31f1170 bodies.

| Parent | Call | Complete visitor FDE | Market inference | Object equal | RELA |
|---|---|---|---|---:|---:|
| 0x49c4280 | 0x49c5173 | 0x4800900..0x4801365 | Perp | 2413/2661 | 65 |
| 0x4ad3210 | 0x4ad4103 | 0x47ffe40..0x48008fa | Spot | 2484/2746 | 69 |

The original RE-008-fam-a-order-decoders build produced 2,982 bytes for
both markets. RE-006-spot-schedule-4821900 changed Spot to 3,110 bytes.
The longer Book visitors call a 131-byte CloidTracker deserializer.
Here each reader instead references 0x649ad38 (+0x296 and +0x290
displacements) and calls the formatting error helper 0x4892290 at
+0x2e3 and +0x2da respectively. The only vtable pointer is at +24.
The reconstructed formatter matches the 25 bytes at 0x4d9ca60 including
the address of the 19 bytes "struct CloidTracker" at 0x7ca99c.
Only the second visitor references 0x649b5d8 and thereby the formatter
at 0x4d9c150 for "tuple struct Spot". The first calls 0x5380020 at
+0x4de. Their parents also occur on the Perp and Spot paths respectively
in RE-006-open-orders-1a90990.

cloid.rs implements a one-field serde struct with explicit invalid-type
handling for an unsigned byte. Informing rustc that this error should
inline lets it eliminate the nested tracker cleanup in that path.
The source annotations are an inference. The map and struct-sequence
implementations preserve the available schema but remain unvalidated
outside the measured byte visitor.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0, GNU c++filt, pyelftools
0.33 and Capstone 5.0.7. Use the allocator archives and clock objects
from RE-006-book-readers-31f1170. Run in a fresh checkout with cached
locked dependencies. No executable is run. --prepare creates a separate
copy of the RE-008 harness and applies both visitor substitutions there.

```bash
set -eu
p=research/work-items/RE-006-book-cloid-4800900
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/visitors.py" --prepare
for i in a b; do
  d="$PWD/work/book-$i"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$PWD/work/i29/both-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --manifest-path work/i29/both/state/b/Cargo.toml --release --locked \
    --offline -j 5 --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/visitors.py" >work/visitors.log
cmp "$p/offline.log" work/visitors.log
python3 -B -m unittest tests.test_fam_a_order_decoders_115
```

Use --generate to reproduce bodies.bin and windows.json or --register
and make catalogue to add both windows to fp-orderbook.json.

## Results and limits

The 16 pairs of linked post-ThinLTO objects agree. There are 4,897
equal bytes before placement and 5,407 after, with zero final masks.
layout.txt records length, first operand offset and symbol or GOT
address inferred from the target. The replay uses S+A-P at each
reference, reusing 60 bindings. Two GOTTPOFF references (+0x2f9 and
+0x2f0) receive the initial-exec to local-exec relaxation with offset
-0x450 witnessed at 0x2fb0190. The only raw differences outside the
134 four-byte fields are the six opcode bytes. Both visitors call the
initializer 0x4e39080. The replay compares the entire CIE, FDE, LSDA,
invalid-type template, expected-length record, empty map record and
formatters. Location checks use the #115 vendor path and length with
the compiled line and column. Truncation, extension, each single-byte
change, malformed TLS opcodes and damaged unwind records are rejected.

29 helper bindings agree outside their own relocation fields. The
254-byte cleanup symbol still falls short of the 417-byte pair at
0x4852d60 and 0x4857540. RE-006-level-iter-5252e30 compares them in
another build. No helper credit here. This closes the two outer
extent differences in the earlier Book packet. Original compiler
settings, nested types, transitive cleanup, a single integrated link
and runtime equivalence remain open. No gate change. Next reconcile
the two array destruction paths with the decoding harness.
