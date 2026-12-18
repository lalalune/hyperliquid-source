# RE-001 #3929 · EVM pool membership at 0x4210e00

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Source and inventory baseline
`9cd220581064be136f754eadf4b715474dcfc08c`. Static analysis only.

## Evidence

The graph finds one caller, [0x434daa0, 0x434dc93). It copies the
20 bytes at input +336, resolves the first 336 bytes at 0x434daf3
and saves the 32-byte result. A flag selects the object at +0x2240
or +0x25f0. After 0x4212270 and optionally 0x42119d0, the call at
0x434dc20 queries that object with the saved address and hash. A true
result selects 0x1a2, false selects 0x164. Their meaning remains open.
[records.json](records.json) includes the caller bytes and disassembly.

[0x4210e00, 0x4210f91) dispatches on the leading capacity niche.
The tree arm compares 20 bytes per key through memcmp and follows
eight-byte child pointers from node +0x1f0. The compact arm calls
0x4551fd0, checks the result and logical index against length, wraps
at capacity and loads the vector from row +24 with stride 48. On
either hit the loop advances by 352 and passes item +16 to 0x3ef3bd0
at 0x4210f44. All 32 returned bytes participate in equality. Empty
containers, misses and an exhausted vector return false. An equal
hash exits early. The stride and map agree with the adjacent
[counted replacement](../RE-001-node115-evm-pool-count/).
This supports EVM transaction membership by address and cached hash.
Field and method names, timestamp representation and hash computation
are inferred or opaque.

## Implementation and comparison

[lookup.rs](lookup.rs) uses the repository's L1Map and the MIT
[buffered-leaf selector](../RE-001-node115-abci-buffered-leaves/).
The search boundary is inferred from the separate target call. Removing
inline(never) yields 935 bytes against 401. Both normal builds agree
byte for byte. Only the lookup enters fp-evm.

| Start | Length | Raw equal | Equal outside fields | Role |
|---|---:|---:|---:|---|
| 0x4210e00 | 401 | 390 | 389/389 | New EVM member comparison |
| 0x4551fd0 | 509 | 489 | 489/489 | Existing rust-alloc search |
| 0x3ef3bd0 | 235 | 216 | 211/211 | Shared cache selector |

The only masks are four-byte compiler relocations. The lookup's
GOTPCREL at +131 resolves to GLOB_DAT memcmp at 0x64dfb50. PLT32 at
+224 and +325 name the exact local search and selector sections.
[verify.py](verify.py) checks the five search imports, selector PC32
table at 0x7bec2c and five initializer calls. It replays the selector
packet's five relative branches, five OnceLock initializers, ten vtable
methods, two once.rs Locations and compute boundaries on this object.
CIE bytes and FDE bytes outside the CIE and start pointers agree for
all three functions. No LSDA. One bit changed at each byte, including
each displacement byte, fails the combined comparison. Truncated bodies
and shifted starts fail too. Runtime libc, hash preimages, the opaque
compute bodies, whole caller equivalence and final placement remain open.

## Seven proposed inventories

[members.tsv](members.tsv) replays the [pool join](../RE-001-node115-evm-pool-count/)
on the frozen catalogue and adds this one comparison. It retains the four
proposed drop exclusions. Three newly registered entries join and six
staking or info-api entries now have vendored ownership. This yields
3617 + 3 − 6 = 3614 unique physical FDEs. The added and removed lists
in records.json use the earlier staking-map-closure baseline. Existing
evidence keys follow the pool join. Identical bodies share raw_group.
The two DEX shims remain context comparisons only.

| Component | Proposed | Raw | Reloc | Context | Extent miss | Open | Outside | Through dependencies |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| bridge | 345 | 144 | 189 | 0 | 0 | 12 | 54 | 82 |
| evm | 580 | 170 | 348 | 0 | 1 | 61 | 402 | 600 |
| staking | 756 | 344 | 386 | 0 | 6 | 20 | 63 | 117 |
| dex-registry | 621 | 180 | 433 | 2 | 0 | 6 | 271 | 391 |
| l1-shared | 608 | 49 | 511 | 0 | 0 | 48 | 834 | 1104 |
| info-api | 537 | 99 | 434 | 0 | 0 | 4 | 118 | 286 |
| evm-rpc | 167 | 10 | 138 | 0 | 0 | 19 | 243 | 529 |
| Total | 3614 | 996 | 2439 | 2 | 7 | 170 | — | — |

Outside counts reachable unallocated FDEs, stopping at registered
functions. The final column continues through dependencies. These sets
overlap across components. Computed dispatch, data boundaries and
non-FDE code limit completeness. No gate request. Next trace the
0x4212270 insertion and its per-address limit through the same caller.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, binutils 2.42 and rustc 1.95.0 (59807616e).
Direct Rust 2024 object builds use opt-level 3, one codegen unit
and overflow checks. No captured binary or probe runs.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-lookup
bash "$p/build.sh"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py
make verify catalogue-check reproduce
~~~

Use --cache after scanning the same target. To regenerate the packet
run verify.py with --write, then --register and make catalogue.
