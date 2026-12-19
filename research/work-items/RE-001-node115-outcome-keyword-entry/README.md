# RE-001 #3929 — UnvalidatedKeywordToValue newtype entries

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4d3c604327. Static only. Action-wire. No gate request.

## Evidence

Both S3 empty-attribution FDEs load the same 25 bytes at 0x7d2ce4
into the name argument via LEA, set ECX to 25 and tail jump. The
compiled objects for the two derived Deserialize implementations
carry the same literal, UnvalidatedKeywordToValue. The body bytes
alone cannot distinguish the two generic instantiations. All VAs
are hexadecimal ELF addresses, ends exclusive.

| FDE | E8 call sites | ContentDeserializer newtype helper | Visitor |
| --- | --- | --- | --- |
| 44bead0..44beae1 | 39e8cf5 and 3a00a68 | 3aa6830 | 3b54280 |
| 44beaf0..44beb01 | 39ab076 and 39c5856 | 3aa01c0 | 3b54110 |

In the two builds the implementations differ in their incoming sets
of caller extents and relocation offsets. The first is reached in
3904 and 5218 byte struct decoders. The second is reached in 5879 and
3924 byte decoders. Following the actual compiler symbols then leads
to two 112-byte helpers. Both their +44 and +70 fields select the
same visitor within each helper. The first visitor is 425 bytes,
the second 362. Swapping them fails the extent check. Both helpers
also reference deallocation slot 0x64df4a0 twice and the unwind PLT
at 0x63f0a50. census.json records the exact fields and target bytes
of the wrappers, plus the helper and parent hashes, comparisons and
operand destinations.

The action-wire allocation follows the derived type in outcome.rs
and the existing two visitor comparisons in RE-010-alt-action-deserializers.
The peer generic functions are serde code. The enclosing template
inputs are models. The result does not determine every concrete
deserializer type or authorize further ownership by adjacency.

## Comparison and limits

The unmodified MIT harness from RE-002-node115-deps-wave-deployments
uses serde 1.0.229, checked overflow and ThinLTO. Two locked offline
builds with rustc 1.95.0 59807616e and 16 units agree on all sixteen
saved deps_requests codegen objects. Only the two 17-byte entries
are new. Zero raw-equal, two relocation-qualified, zero unmatched.
One unlinked sequence stored once. Raw agreement 18/34, stable 18/18.
The only masks per wrapper are four-byte PC32 at +3 and PLT32 at +13,
both with addend -4. A one-bit alteration at every stable byte fails.
A change at each displacement byte survives masking and fails the
destination test. Shortened frame ranges fail. All ten body comparisons
pass outside their own ELF fields and unwind_compare_115 reports equal
frame programs, CIEs and decoded exception metadata. The eight supporting
FDEs earn no new credit. Transitive operand identity, other callers,
data placement, runtime decoding and whole ELF identity remain open.
Next identify the error types distinguishing the two visitor families.

## Reproduce

Linux x86-64, Python 3.12.3, commands at repository root. Neither
the harness nor the captured node is run.

    D=research/work-items/RE-001-node115-outcome-keyword-entry
    H=research/work-items/RE-002-node115-deps-wave-deployments
    W=$(mktemp -d work/keyword.XXXXXX)
    for n in one two; do
        RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD=/src" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build --release --offline --locked -j4 --manifest-path "$H/Cargo.toml" --target-dir "$W/$n"
    done
    (cd "$D" && sha256sum -c MANIFEST.sha256)
    python3 -B "$D/census.py" "$W/one" "$W/two" > "$W/log"
    diff -u "$D/offline.log" "$W/log"
    python3 -B "$D/register.py"
    python3 -B tools/byte_window_overlaps.py
    python3 -m pytest -q tests/test_fde_extents.py tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
    make verify catalogue-check

Initial generation adds --write to census.py and --register to
register.py before make catalogue.
