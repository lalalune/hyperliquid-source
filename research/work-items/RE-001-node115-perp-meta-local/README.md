# RE-001 #3929 · PerpMeta under the meta key at 0x3c408d0

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8601f56194. Static comparison only. No gate requested.

## Evidence

ELF VAs, end exclusive. The unassigned s3 residual 0x3c408d0..0x3c40ce7
is reached at 0x448143f from 0x4481380. The named path stores the four
bytes meta at 0x4481427. The writer emits universe and pdi inline,
references marginTableIdToMarginTable at 0x7bbef3, collateralToken at
0x7bbf0d and collateralTokenName at 0x7bbf1c. The universe helper at
0x414d3e0 calls the registered PerpAssetInfo writer 0x44a5a70 at
0x414d4a4. The second collector at 0x4173730 calls write_array_len
0x3d50540 at 0x41737d8, calls 0x41c4830 and advances by 72 at
0x4173909. This supports an assets metadata record with a sequence of
margin table pairs. Exact type names are inferred.

## Implementation and comparison

build.sh uses the MIT RE-004-node115-perp-asset-writers locked workspace
in scratch. The L1Map implementation is placed in the PerpMeta module
and calls collect_seq on its iterator. The earlier cross-crate map
writer for 0x5a26ba0 differs from this target outside RELA at +284
and +285. It compares the serializer byte at +27 to one and branches
on inequality. This placement compares to zero and branches on equality.
Both branches agree for valid Rust bools. The module arrangement
reproduces the code without establishing the original source organization.
A local collect_map trial also fit the outer body. Its call symbol
conflicts with the observed array header. The retained probe requires
collect_seq. Both default and struct-map config symbols yield the same
body. Only one candidate is registered.

Two builds agree on one full 1,047-byte STT_FUNC. 989 bytes agree
raw, 975/975 outside 18 four-byte RELA fields. Four PC32 fields
reference literals. At +334 the addend is +6, selecting ten bytes
into the same 26-byte key as +346. All remaining addends are -4.
The checker binds the four literals by content, checks 14 PLT32
destinations at FDE starts, and places S+A-P using observed addresses.
CIE, CFA and range agree and no LSDA is present. comparison.json
contains raw bytes, relocations, bindings, edges and frame bytes.

Changing any byte, shortening the range, or using the earlier writer
fails the comparison. Rust tests check both map representations,
named and positional prefixes, and a sequence containing one pair.
No credit for helper bodies, independent link prediction, other callers,
global data, vtables or complete identity. Next resolve the concrete
key and value layout through pair writer 0x41c4830.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), ThinLTO, 16 CGUs, overflow checks,
serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14. Only independent
tests execute.

    set -eo pipefail
    p=research/work-items/RE-001-node115-perp-meta-local
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" i69asset1
    bash "$p/build.sh" i69asset2
    python3 "$p/check.py" work/i69asset1 work/i69asset2 | diff -u "$p/offline.log" -
    python3 -m unittest tests.test_assets_perp_asset_writers_115
    make verify catalogue-check

For initial registration append --register to the checker command
and run make catalogue. Uses RE-009-node115-abci-config-readers
for object and literal checks and vaults_registry_i3925 for fp-assets.
