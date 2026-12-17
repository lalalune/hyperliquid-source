# RE-009 · Dynamic block-reader prefix

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses here are ELF virtual addresses. Can the [height-key comparison](../RE-009-node115-block-table-keys/README.md)
be extended through its 224-byte prefix callee? The earlier 227-byte
comparison remains in that packet.

## Observed calls and data

0x26990e4 in the height-key builder and 0x26980a9 in the inclusive
scanner call 0x2697f20. The scanner builds both seek bounds first, via
0x2698086 and 0x269809c. The point call to the key builder is 0x2698f67.
At 0x2697f2b the bytes 48 8b 5e 10 load the length through RSI.
A zero length skips allocation and initializes a 0, 1, 0 triple. Otherwise
0x2697f37 loads RSI+8 and 0x2697f63 copies exactly the length into a new
buffer. A second triple at rsp+0x20 is always 0, 1, 0. The instruction
ba 02 00 00 00 at 0x2697fb4 sets the count to two. The call to 0x231fef0
passes both triples. The nonempty temporary is freed via 0x64df4a0.
The unwind call at 0x2697ff3 uses 0x26a9b50 to clean up both vectors.

## Rust comparison

The [table method](../../../src/node115-db/src/block_reader/table.rs)
checks the signed length bound of a byte vector in debug builds. Reading
its length before cloning lets the release optimizer use this invariant.
The bound follows from Rust allocation semantics. The target shows
no independent signed-length rejection here. The original Rust expression
and optimization settings are unknown.

The [library](bounds.rs) builds both endpoints using the same table
method. It is compiled at optimization level 3. The final [executable](probe.rs)
uses level 2 with ThinLTO and 16 codegen units. With a public prefix call
in a separate compilation unit the old fixture also returns the result
pointer in RAX. With full argument promotion an internal rebuild passed
pointer and length separately. Here the private table module retains
the two field loads and writes into the caller's destination.

| Target | Rust / target bytes | Raw equal | Result |
| --- | ---: | ---: | --- |
| Height key 0x26990d0 | 244 / 241 | — | Excluded here |
| Prefix 0x2697f20 | 224 / 224 | 197 | New first-party window |
| Concatenation 0x231fef0 | 406 / 392 | — | Excluded here |
| Cleanup 0x26a9b50 | 48 / 48 | 40 | Already covered |

[Records](records.json) identify the live linked functions, their raw
[object bodies](rebuilt.hex), all RELA fields and the two differing
extents. Only four-byte PLT32 and GOTPCREL operands with addend −4
are masked in the two matching bodies. The [verifier](verify_prefix.py)
follows the key to the prefix and requires that both call the same
concatenation and cleanup bodies. It checks each destination, including
the allocator slots and memcpy import. Single-byte mutations of all 272
bytes are rejected by unmasked comparison or by destination checks.

The prior build still matches the height key, concatenation and cleanup.
The two key [symbol suffix changes](keys-symbols.diff) and one
[guard suffix change](guard-symbols.diff) are retained. Raw bodies,
bindings by address and previous negative results are unchanged.
The separate builds do not establish the entire chain in one image.
The pinning helper at 0x2a0d810, complete scan, caller scheduling,
exception metadata and whole-ELF identity remain open.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, overflow checks enabled,
tikv-jemallocator 0.6.0 and Capstone 5.0.7. From the repository root
with the locked crates cached offline, repeat in separate build directories.

```sh
set -e
p=research/work-items/RE-009-node115-block-reader-prefix
t=$(mktemp -d "$PWD/work/reader-prefix.XXXXXXXX")
bash "$p/check.sh" "$t"
bash research/work-items/RE-009-node115-block-table-keys/check.sh "$t"
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" -- --check
for flag in '' --release; do
  CARGO_TARGET_DIR="$t" RUSTFLAGS="-C save-temps" cargo +1.95.0 test \
    --offline --locked $flag --manifest-path src/node115-db/Cargo.toml
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Proof of change: Both builds gave identical executables and records.
The 72 boundary pairs cover empty and binary prefixes, excess capacity,
equal endpoints, byte carries, the high bit and maximum height. Changing
one output leaves the other intact. Both runs also reproduced the earlier
70 suffix checks. All 40 database tests passed in each profile.

Runtime logs: [Offline validation](validation.txt). No captured ELF was executed.
