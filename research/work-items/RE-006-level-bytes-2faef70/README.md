# RE-006 #3915 · Level byte-sequence visitors

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d5b0cb6e8f. Can the two Level visit_seq copies be distinguished
through the LevelSummary call and reproduced through cleanup?

## Evidence

ELF VAs. Each caller has a single call to its visitor at +0xac1. Each
visitor has a direct call at +0x3ef (operand at +0x3f0) to a different
U8Deserializer specialization for the final summary.

| Caller and site | Half-open visitor | Summary | FDE | LSDA | Raw equal |
|---|---|---|---|---|---:|
| 0x30cd250 + 0xac1 | 0x2faef70..0x2faf524 | 0x43fa040 | 0x11c36dc | 0x294e08 | 1384 |
| 0x31aa9b0 + 0xac1 | 0x2faf530..0x2fafae4 | 0x43f74a0 | 0x11c3730 | 0x294e44 | 1379 |

The compiled Rust source in RE-008-alt-exchange-book-records/harness/l/src/book.rs
models a six-field Level. Three optional BookOrderKey visitors share
0x3805900. The deque and priority map visitors reach 0x380c300 and
0x3601120. The invalid-length edge reaches 0x2f7fe90 with a reference
to the 28-byte string "struct Level with 6 elements" through 0x6464310.
The Expected vtable at 0x64624d0 points to 0x5c4f180. The overflow
location at 0x6473f88 uses serde_core/src/de/value.rs line 1096.
The recorded absolute build path and length replace the local vendor
path and length only for that data comparison. See offline.log for all
relocation fields, bindings, target records and unwind bytes.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, pyelftools 0.33,
Capstone 5.0.7, GNU c++filt and an offline locked dependency cache.
Use two fresh output directories. Static analysis only.

```sh
set -eu
p=research/work-items/RE-006-level-bytes-2faef70
e=research/work-items/RE-008-alt-exchange-book-records/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
  CARGO_TARGET_DIR="$PWD/work/level-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 build --manifest-path "$e/Cargo.toml" --release --offline --locked -j 5
done
python3 -B "$p/level.py" work/level-a work/level-b >work/level.log
cmp "$p/offline.log" work/level.log
python3 -B -m unittest tests.test_alt_state_decoders_115
```

Append --generate to the level.py invocation to regenerate bodies.bin
and windows.json. Use --register instead and then make catalogue for
the two replacements through the existing orderbook registrar.

## Results and limits

The 16 linked post-ThinLTO objects agree across the two builds. The
comparison strips crate hash annotations in demangled names only and
checks the original object digest and RELA list. One compiled body serves
two distinct FDEs. The PerpMarket source label is representative. These
bytes alone cannot assign markets to copies.

2763 of 2920 bytes agree before placement. Each row in level.txt gives
the symbol role, size, first RELA offset and the two target bindings.
Using S + A - P with A = -4 for 44 PC32, PLT32 and GOTPCREL fields
yields 2920 equal bytes with no masks. The CIE, placed FDE and LSDA
all agree without a padding adjustment. The replay rejects short and
long extents, each single-byte flip, each operand shifted by eight,
and changes to the frame or LSDA.

Callee checks stop at the named edges. The 43-byte map cleanup at
0x3007200 agrees outside its own relocations. The 849-byte tree helper
at 0x392f260 differs in 14 bytes outside relocations. At +0x43 and
+0x1f4 the target moves RBX to RDI before zeroing EAX and the object
does so afterwards. No helper or enclosing reader is claimed. GOT and
PLT destinations rely on the target link layout. Transitive dependencies,
failure behavior, component identity and whole-ELF comparison remain
open. No gate requested. Next compare the Level map field fallback and
its callers against their existing Foundation records.
