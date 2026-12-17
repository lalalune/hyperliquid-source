# RE-002 · TCP compression snapshot collection

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The complete FDE at `0x477d970..0x477dc7c` is 780 bytes. The
earlier RE-012 TCP stream polls packet supplied a 1,039-byte
specialization. The previous candidate, path, offset and digest
remain checked in [replay](rebuild.py). Two clean ThinLTO
builds of the [probe](probe.rs) gave an identical 780-byte
STT_FUNC. Before linking, 752 bytes agree. Placing all eight
AMD64 fields gives exact equality across all 780 bytes.

## Reconstructed behavior

After the collector takes a first row, it allocates four 32-byte
records and walks 40-byte HashMap buckets. Three atomic
exchanges clear the counters at Arc payload offset 16. Each
running sum has two carry-dependent conditional moves. The
three additions happen before rejecting a zero raw count.
A row stores the key, raw bytes, block count and encoded/raw
ratio. The probe uses the existing TCP report layout and keeps
the key optional in the map output alongside the three counts.
The filter-map closure creates the final record. Returning the
whole optional record from the first closure produced 812
bytes in another trial. The observed saturation is reproduced
with an overflowing sum and an explicit saturating fallback.
The probe is a code-generation witness. The exact original
Rust expression, original generic type names and atomic ordering
remain uncertain.

## Placement and limits

The two 16-byte compiler constants occur uniquely in .rodata.
All three GOT bindings resolve to independently exact helper
functions. The nearest exact RawVecInner reserve helper is at
`0x4787e90`. Unwind uses the call in the timer drop at
`0x5cef850`. The iterator destination is selected without
reading the collector. Of all other FDEs, two have three
adjacent carry/no-carry conditional move pairs. Only one also
has three exchanges at +16, no calls and the same pair of
floating-point constants. Its start is `0x4782260`.

**The associated iterator is still a negative result.** The
compiler emitted [405 bytes](iterator-negative.bin) against
406 bytes at `0x4782260..0x47823f6`. It uses a different load
order and split stores for the key. No iterator bytes count
toward this match. This packet resolves one specific collector
and leaves complete library, compiler and node parity open.

The [comparison](linked-comparison.json) records all placement
and corruption hashes. The independent [verifier](verify.py)
checks the FDE and all eight actual destinations. Capstone
5.0.7 reports two bytes for the 66-prefixed movapd displacement.
The verifier checks the opcode, instruction end and full signed
four-byte field explicitly. Eight shifted destinations, all
50 alternatives including the remaining exact reserve helpers
and 780 single-bit corruptions fail. No bytes are masked.

## Offline replay

Use the repository root, cached crates, Rust 1.95.0, GNU readelf,
Python 3.14, Capstone 5.0.7 and pyelftools 0.33. The existing
locked listen-bind package supplies tikv-jemallocator 0.6.0.
Its binary is never run. The [probe build](build.sh) compiles
a library with 48 codegen units and a ThinLTO root with eight.
Only the separate synthetic test program runs.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-lz4-collector-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
source=research/work-items/RE-012-node115-listen-bind
for rep in a b; do
    d=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$d/windows.json"
    git archive "$base" src "$source" research/work-items/RE-012-node115-tcp-stream-polls/rebuilt.hex | tar -x -C "$d"
    CARGO_TARGET_DIR="$d/deps" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
        --manifest-path "$d/$source/Cargo.toml" --bin listen-bind \
        --offline --release --locked -j2 -- -Ccodegen-units=8
    sh "$p/build.sh" "$d/deps/release/deps" "$d/out"
    python3 -B "$p/rebuild.py" --registry "$d/windows.json" --input-root "$d" --target-dir "$d/out"
done
python3 -B "$p/verify.py" --registry "$d/windows.json" --input-root "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. The [offline log](offline.log) includes
the two distinct probe builds using identical allocator rlibs
from the retry cancellation experiments, object hashes,
unmasked comparisons and synthetic tests of overflow, zero
intervals and vector growth. No captured executable or live
service was used.
