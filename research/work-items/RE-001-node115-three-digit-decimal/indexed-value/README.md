# RE-001 #3906 Foundation indexed literal value to dispatch

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c403953b25944ccc3b124c3c5f35afa6d39dfec7 had separate lookup and
split operations. Independent src/node115-three-digit-decimal/lib.rs
638b0305a92a16204a8f1e92842c4dd0941c252bd72ae26bebda738a44e3362f
connects the static route, preserving the shared string length checks.
Cargo.lock unchanged.

## Reproduce

Linux x86-64 repository root, rustc and binutils in raw.txt, Python 3.12.3
and Capstone 5.0.7 for the sibling lookup oracle. Only local Rust runs.

    p=research/work-items/RE-001-node115-three-digit-decimal
    for s in "$p"/*/replay.sh; do
        bash "$s" >work/current.txt && diff -u "${s%/*}/raw.txt" work/current.txt || exit 1
    done
    cargo test --release --offline --locked --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

raw.txt records FDEs and selected linked VA ranges. At 177bb47 the nonzero
index selects a header. Tag 8 returns the lookup error immediately.
177bbed copies the record to rsp+88 (hex offsets), including its tag
at rsp+c8. 177bc45 saves the offset after all index bytes. 177bc52
scans one string. Failure jumps to 177bd12 with the code and skips
rewind. Success restores the offset at 177bc85 for the sole 177b440
call at 177bc99. See raw-split for the reset and descriptor table.

The non-null descriptor is moved to rsp+128. The unsigned compare and
conditional move at 177bcf0 select zero below tag two, otherwise tag
minus one. At 177bd0b rdx points to the header and rcx to the value.
1797e38 uses the selector for signed offsets at 48618c. Tag 6 has no
static row. The normal path and string error path reach 177dd80.

## Comparison and limits

check.rs uses decoded table tags from index-lookup, selector constants
and the relative relocation at 64e07d8. Payload addresses are recorded
during input construction. All 2928 dispatches matched across 61 rows,
three leading forms including padded indices, two initial offsets, two
owner forms and four payload encodings. Eleven error or helper boundaries
and two exclusions passed. Wrong table, threshold and decrement each
failed. No execution of target bytes, dynamic clone, encoded decoding,
cleanup, allocation failure or compiled/normalized match claimed.
No gate or registration request. Next resolve value replacement in
the ordinary-name arm at 1797e41 and its null first-word branch.
