# RE-001 #3929 — Header cache FnOnce shim at 0x4354360

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 384836c2c7. Static only. Foundation allocation, dependency
rust-core. One empty-attribution extent in the S3 residual ledger.

## Evidence

The cached ABCI writer at 0x4305850 tests the state at +0x300 against
2. The slow path forms the cache address at 0x43058c4 and calls
0x43ccd70 at 0x43058d7. See RE-001-node115-abci-buffered-leaves.
The initializer loads 0x6487df8 at 0x43ccda0 and calls through
0x64e2260 to 0x5baafe0. All addresses are ELF VAs with exclusive ends.

The unmodified MIT harness from RE-011-node115-evm-block-node-176cc20
emits the initializer, both callbacks and their table in one object.
Its CachedHeader::hash uses once_cell 1.21.4 get_or_init with a
borrowed Header. The .data.rel.ro descriptor has null drop, size 24
and alignment 8. The object and target have identical 40 raw bytes.
Resolving the two object R_X86_64_64 records against the target
RELATIVE addends distinguishes the methods even though they both
compute the same value.

| FDE | Role | Equal raw | Outside relocations |
| --- | --- | --- | --- |
| 43ccd70..43ccdb7 | OnceCell initializer | 63/71 | 63/63 |
| 4354360..435439e | +24 core FnOnce shim | 58/62 | 58/58 |
| 43ccdc0..43cce01 | +32 closure | 61/65 | 61/61 |

0x6487e10 is the sole RELATIVE reference to the shim. At 0x4354368
it loads the second capture before taking and clearing the first.
The closure keeps the environment pointer across the call and loads
the second capture at 0x43ccdde instead. Both sites call through
0x64df880 to 0x1426dc0 and store tag one followed by 32 bytes.
The register and operand details are in census.json. The two GOT
targets have existing windows for once_cell initialize_or_wait and
alloy-consensus Header::hash_slow respectively.

The matched shim is present even though the examined initializer route
uses its sibling. In initialize_or_wait the state dispatch at 0x5bab01e
uses the table at 0x93f738. All four target offsets agree with the
compiler PC32 addends after subtracting the entry offset. Arm zero at
0x5bab033 checks the callback and attempts a compare-exchange. On
success 0x5bab064 reloads the vtable saved from RDX at 0x5baafee.
0x5bab069 calls +32, the closure. The checker compares the saved
argument instructions and the dispatch spans at offsets [14,30),
[46,65) and [69,153) of this helper, omitting the TLS relaxation and
checking the table operand separately. These spans have no new credit.

## Comparison and limits

Two clean builds give the same complete post-ThinLTO hlevm object.
Only the 62-byte rustc core shim gets new credit. The initializer
and closure have existing windows. Zero raw equal, one relocation
qualified, zero unmatched in the selected set. Its only mask is
GOTPCREL at +27. The supporting rows use PC32 at +51 and GOTPCREL
at +62 in the initializer and GOTPCREL at +26 in the closure.
All are four bytes with addend -4. The replay checks every destination,
each stable byte mutation and each displacement mutation, rejects swapped
vtable destinations and shortened frame ranges, and requires identical
CIE and CFA programs with no LSDA.

The model hash_slow is an opaque stand-in with the same call boundary.
No hash algorithm, linked helper body, live dispatch, data placement,
complete receiver type or whole-node identity is claimed. The vtable
match shows which method would be selected at +24. Whether any path consumes +24
remains open. Next trace the guard drop after the callback returns. No gate request.

## Reproduce

Run from repository root on Linux x86-64, Python 3.12.3, rustc 1.95.0
59807616e, opt-level 3, checked overflow, ThinLTO, 16 units, locked
offline dependencies. Nothing produced by the build is run.

    D=research/work-items/RE-001-node115-once-header-fnonce
    H=research/work-items/RE-011-node115-evm-block-node-176cc20/harness
    W=$(mktemp -d work/header-shim.XXXXXX)
    for n in one two; do
        cargo +1.95.0 rustc --release --locked --offline -j4 --manifest-path "$H/Cargo.toml" --target-dir "$W/$n" --bin evm_block_node_176cc20 -- -Csave-temps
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
