# RE-001 #3929 · Reference Debug for a map with 40-byte entries

Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1dbda9dbdd. Foundation allocation, dependency rust-core.
Static only. No gate requested.

## Evidence

The empty-attribution s3 FDE at ELF VA 0x3c4c600..0x3c4c807 is
addressed by the LEA at 0x41ca197 in 0x41ca180. The formatter
loads a pointer from the first argument. It opens a debug map,
selects the ring or tree representation, advances the ring by
0x28 at 0x3c4c751 and addresses the second field at +0x10.
At 0x3c4c775 it calls BTreeMap iterator next 0x37cb5f0. The key
and value vtables at 0x6482160 and 0x6482180 each hold size and
alignment 8 for a reference. The +24 relocations name 0x38db300
and 0x3d817b0. DebugMap::entry uses 0x64e1ec0 resolving to
0x167e3c0. The checker compares both brace literals, panic text
and the core fmt/builders.rs source location. See comparison.json
for raw target bytes, table destinations and compiled symbols.

## Implementation and comparison

The MIT RE-001-node115-residual-map-debug formatter is instantiated
in scratch with [u64;2] and [u64;3] wrappers. Those are layout
representatives. The compiled outer symbol is the blanket Debug
implementation for a reference. The two storage variants and loop
are consistent with L1Map. The wrapper's risk allocation alone cannot
identify either payload. No first-party credit.

Two fresh rustc 1.95.0 ThinLTO builds match in bytes, references
and CFI. One complete 519-byte STT_FUNC matches 483 bytes raw,
483/483 outside nine four-byte RELA operands with addend -4.
Each target displacement resolves to its recorded destination.
CIE and CFA agree and no LSDA is present. Swapping vtable addresses,
shortening the frame or flipping the low bit at any byte fails.
Vtable method behavior, actual type names, independent link addresses,
global data, other users and full identity remain open. Next identify
the payloads via the two dynamic formatting methods.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools,
GNU c++filt and Rust 1.95.0. The checker uses the prior packet's flags
(-O3, overflow checks, 16 CGUs, ThinLTO import limit 40, saved objects,
v0 symbols). The linked probe is inspected statically.

    set -eo pipefail
    p=research/work-items/RE-001-node115-debug-map-ref
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    make verify catalogue-check

For initial registration append --register to the checker command
and run make catalogue. Registration uses vaults_registry_i3925
with the dep-rust-core-02 shard.
