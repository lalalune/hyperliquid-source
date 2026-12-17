# RE-010 #3925 Vault Vec writer at 0x28b9990

Component vaults, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b2e0fbe83da214435193396931804cbf71e77480`. MIT changes to the independent
RE-001-i3925-vaults-vault-rmp-serialize harness, using its unchanged locked
dependencies. Static analysis only. No captured program or rebuilt binary run.

## Question and observations

Can the existing 13-field Vault serialization model account for the owned
Vec writer with an out-of-line create_time call? The original derive harness
emits 1165 bytes (the already registered 0x44a6a20 and 0x4d7e5d0). With a
non-inlined newtype wrapper and a second name only on the borrowed writer
the Vec body was 1157 bytes, lacking the name arguments. Giving the owned
serializer a second name as well produces **1169 bytes**, one unique masked
hit in .text. The second name is a codegen control, with no claim of an
upstream Timestamp type. The derived 808-byte sibling is already covered
at 0x28b9e30 and receives no additional credit.

ELF VAs, half-open intervals. The direct call at 0x221657b (e8 10 34 6a 00)
inside [0x2216070,0x22168b8) enters [0x28b9990,0x28b9e21). Both extents
come from .eh_frame. The 15 bytes before the next FDE are excluded.
The prefix combines the configuration byte at +0x1b with 0x8d or 0x9d
(map or array of 13). The create_time key uses immediate stores at
0x28b9add and 0x28b9aeb. At 0x28b9afb the code loads 0x459f78 ("Time"),
passes length 4 and calls 0x226cf70 at 0x28b9b0d. The three keys is_closed,
allow_deposits and always_close_on_withdraw share 0x29410e0. Field order
and the matched callee at 0x293d950 support the earlier inference that
the 391-byte clone handles lockup_duration.

## Comparison and limits

Two fresh rustc 1.95.0 builds (59807616e, LLVM 22.1.2) gave identical
body bytes and comparison records. See bodies.bin and records.json for raw
object bytes, hashes, FDEs, all raw differences, exact masks, destinations
and per-callee results. 1065/1169 positions equal before masking. All
1057 non-relocation bytes match. Only the 22 PLT32 call operands and six
PC32 literal operands are masked (four bytes each, addend -4). All six
object literals including the cross-unit Time allocation equal their target
data. Repeated symbol references have consistent destinations. Every
single low-bit flip at an unmasked byte, every +8 relocation shift and
a one-byte truncation are rejected. No relocation was applied.

Seven of ten distinct direct callees agree in extent and outside their
own relocation slots. No recursive destination or data closure is claimed.
The string writer (532 vs 650), time wrapper (183 vs 172), and user_states
field (205 vs 415) differ in size. HashMap in the harness is a layout
stand-in. No indirect calls in this parent. No vtable, unwind-byte, linked
layout or full component equivalence established. Identity stays open.
Next investigate the 72-byte deque element stride at 0x2940610.

## Reproduce

From the checkout root, Python 3.12.3 with pyelftools 0.33, GNU binutils,
Cargo 1.95.0, Linux x86-64, locked crates cached. Use fresh work directories.
The harness release profile uses opt-level 3, overflow checks and ThinLTO.

```sh
d=research/work-items/RE-010-i3925-vaults-vec-time
base=research/work-items/RE-001-i3925-vaults-vault-rmp-serialize
cargo +1.95.0 fetch --locked --manifest-path "$base/harness/Cargo.toml"
for i in 1 2; do
  mkdir -p work/vtime$i
  cp -r "$base/harness" work/vtime$i/
  (cd work/vtime$i/harness && git apply "../../../$d/time.patch")
  CARGO_TARGET_DIR=$PWD/work/vtime$i/out RUSTFLAGS="-C save-temps" \
    cargo +1.95.0 build --offline -j4 --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path work/vtime$i/harness/Cargo.toml
done
objdump -d -Mintel --start-address=0x28b9990 --stop-address=0x28b9e21 artifacts/node/115/hl-node
python3 "$d/compare.py" work/vtime1/out work/vtime2/out
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To regenerate body and records add `--write`. To register via the repository
vaults shard writer add `--register` then run `make catalogue`.
