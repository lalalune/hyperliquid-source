# RE-011 · #3918 · Reth115 signed transaction list

Slice A, bx_kg44v4m7_agent-1. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two new EVM windows (817 bytes) from the call at 0x176b952 in the
[block conversion](../RE-011-node115-evm-block-wire-176b890/README.md).
The source uses the [unsigned transaction model](../RE-011-node115-evm-tx-wire-176b400/lib.rs)
and a new signed envelope. The first row is a control only. Upstream
already registered it as node115-xcopy-1768680 while this work was local.
No gate change.

| Complete FDE, end exclusive | Inferred role | Length | Raw equal | RELA fields | Equal outside fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x1768680..0x1768aa0 | Drop signed envelope | 1056 | 916 | 35 | 916/916 |
| 0x1768aa0..0x1768b5e | Drop converted prefix and release source allocation | 190 | 170 | 6 | 166/166 |
| 0x1768fe0..0x1769253 | Collect signed wire transactions in place | 627 | 567 | 15 | 567/567 |

## Observations

The loop copies 336 bytes to a temporary, advances the input cursor, calls
through slot 0x64e22c0 (RELATIVE to 0x176a1f0), then writes 304 bytes
back into the allocation. The signed conversion itself calls the known
[authorization conversion](../RE-011-node115-evm-auth-list-wire-1769260/README.md)
at 0x176a5b7. The loop computes output capacity as floor(input capacity
× 336 / 304). At capacity 19 the new capacity is 21 with no leftover
bytes. For nonzero leftover bytes the normal path can shrink the allocation.

On conversion failure the call at 0x17691f1 drops only the completed
destination prefix. At 0x1769237 a different guard takes responsibility
for the original buffer during cleanup of unconsumed source elements.
That guard reads a pointer, initialized count and capacity, advances by
304 per completed element, and releases capacity × 336 bytes when capacity
is nonzero. Its cleanup pad continues with the next element after a panic.
Both calls to 0x1768cd0 bind the already registered TransactionSignedWire
destructor. The separate prefix destructor at 0x1768f50 remains unclaimed.
It has an existing foundation candidate and the two guards in this build
address distinct ThinLTO copies of the wire destructor.

At 0x1768680 the four table entries at 0x481350 select offsets 40, 412, 82
and 237 from the function start. The default arm starts at 0x17688aa.
Inferred Legacy, 2930, 1559, 4844 and 7702 variants read the hash cache
state at +0x108, +0x118, +0x128, +0x148 and +0x138 respectively.
The final arm releases a vector with 136-byte elements. The bytes destructor
is indirect through vtable +0x20. The invalid Once state diagnostic matches
the sysroot message, file name, line 91 and column 18. The verifier follows
the nested Location pointer through both object and node relocations.

## Comparison limits

Each binary is an unmodified rustc post-ThinLTO function section. The verifier
checks the STT_FUNC extent, the unique intersecting FDE, every non-RELA byte,
and each four-byte PC32, PLT32 or GOTPCREL field with addend -4. The 16 exact
symbols map bijectively to 16 destinations across the three bodies. The four
table addends are compared relative to the table base. The allocator slots
resolve to the existing native windows at 0x635de30 and 0x635a7a0.
The memcpy and unwind imports are checked by name.

The first rebuild changed symbol suffixes across temporary directories.
The verifier now stages the unchanged source of the path dependency inside
the temporary Cargo workspace. This keeps full symbol names stable without
normalizing them. Two independent workspace builds reproduced records.json.

The harness retains a separate library boundary for the per-item conversion.
It models the output for a cached transaction and omits hash computation.
There is no claim for 0x176a1f0, transitive callees, dynamic vtables, unwind
metadata, original Rust declarations, block replay or component identity.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Rust 1.95.0, GNU readelf 2.42, pyelftools 0.33.
Run from the repository root with the locked crates cached locally.

```sh
p=research/work-items/RE-011-node115-evm-signed-list-1768fe0
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/list/target
python3 "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Proof of change: [Raw difference offsets, object symbols, destinations and
data checks](records.json) cover 1,873 bytes. Three Rust tests check layouts,
capacity boundaries and unwind order. The latter two use observable test
elements of the same sizes. Two source variants remove the cache or reverse
iteration. Six corruptions exercise code, call, dispatch and literal checks.

Runtime logs: [Offline tests and comparison](offline.log). Only the Rust
reconstruction runs. All node evidence is static.
