# RE-006 #3915 · Spot TwapSchedule byte visitor at 0x4821900

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base bf7b68e049 with the sibling RE-006-order-readers-19c5200 and
RE-006-book-readers-31f1170 comparisons. Can inlining the unsigned-byte
error explain the sixth TwapSchedule visitor?

## Evidence

ELF VAs, full FDE [0x4821900,0x4821d94). The call at 0x4a0da80+0x92a
is the one outstanding TwapSchedule sequence edge in the sibling log.
Its 1,065-byte candidate calls a separate newtype reader at +0x8f.
The 1,172-byte target constructs an unsigned unexpected value at +0x8b
and +0x93, loads 0x649b5d8 at +0xa5, and calls 0x4892290 at +0xee.
The vtable's only pointer at +24 resolves to 0x4d9c150. Its 25 bytes
also match after placement, including the address of the 17 bytes
"tuple struct Spot" at 0x7d3a0d. The format string at 0x44f07a carries
the invalid-type and expected-value text. The seven-element struct
record resolves to 0x9107fb. The tail uses "invalid Duration".

The Spot assignment inferred through the trigger paths thus has direct
support in this visitor. The unmodified RE-008-fam-a-order-decoders
harness produced 1,065 bytes for both markets. Inlining only the Spot
Deserialize method left an out-of-line visit_u8. spot.rs independently
implements a usize newtype visitor with the same serde invalid-type
error and requests inlining of both methods. The annotations describe
a successful compiler experiment. The original source attributes are
unknown. The unused newtype and sequence input paths lack target proof.

## Reproduce

From the root on Linux x86-64 in a fresh work directory, with the two
allocator builds and clock objects from the Book packet. Use the same
directory convention as its README, work/book-a and work/book-b.
Only the Rust CGUs are analyzed. No executable is run.

```bash
set -eu
p=research/work-items/RE-006-spot-schedule-4821900
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/spot.py" --prepare
for i in a b; do
  d="$PWD/work/book-$i"
  jem=("$d"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$PWD/work/i29/inline-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 rustc --manifest-path work/i29/spot/state/b/Cargo.toml --release --locked \
    --offline -j 5 --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}" -Clink-arg="$d/clock.o"
done
python3 -B "$p/spot.py" >work/spot.log
cmp "$p/offline.log" work/spot.log
```

--prepare copies the locked harness under work/ and substitutes spot.rs
for the Spot macro invocation. Use --generate to regenerate the window
and body, or --register and make catalogue to add the single window to
fp-orderbook.json. See offline.log for tool versions and source hashes.

## Results and limits

All 16 pairs of linked post-ThinLTO objects agree. One full symbol has
1,078/1,172 equal bytes before placement. The 94 differences lie inside
25 four-byte RELA fields. ADDR gives 16 target-assisted addresses from
the first use of each symbol. Repeated operands reuse those addresses.
Applying S+A-P (slot address for GOT references) gives 1,172/1,172 with
no mask. CIE and FDE match. There is no LSDA. Short, long, single-byte
mutations, the Perp body length and a changed formatter field are rejected.
The panic record uses the #115 serde_core path and length. All eight
direct helper comparisons agree outside their own RELA fields. The two
GOT references resolve to already registered code. No helper credit,
global placement, transitive equivalence, behavior or gate claim.
Next test the related Spot error path at 0x47ffe40. The same experiment
produced a 3,110-byte Book visitor against 2,746 bytes there.
