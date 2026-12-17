# RE-008 #3928 staking voter ring search placement

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on b23129d087fb17d75c92d778a484f275e1bb27b3. Does the full ring
search in the pending vote count match compiled Rust?

## Reproduce

Repository root. MIT probe, rust-alloc sysroot MIT OR Apache-2.0, direct
rustc with no Cargo inputs. Only static builds and ELF reads.

    d=research/work-items/RE-001-node115-staking-reduction
    r=$d/i3928-profile-voter-search
    python3 "$r/compare.py" | diff -u "$r/offline.log" -
    python3 "$d/i3928-profile-count/check.py" | diff -u "$d/i3928-profile-count/offline.log" -
    make verify catalogue-check

## Evidence

Change types: non-ui
Test results: two identical builds, 595 caller traces and make verify passed. catalogue-check reported stale shared README.md.
Proof of change: the earlier count packet interpreted the search. Two independent temporary builds now reproduce its complete FDE without masks.
Runtime logs: [compiler, linker, relocations, controls](offline.log) and [body record](body.json).

ELF VA 0x4352ab6 inside [0x4352850,0x4352bc9) calls
[0x4552770,0x455293b). The caller tests RAX for zero and counts the
hit. The sibling count log retains instruction bytes for both complete
FDEs and exercises wrapped searches through the actual call edge.

## Implementation and comparison

search.rs instantiates VecDeque binary_search_by on 32-byte keys.
compare.py compiles twice with rustc --edition=2024 -O --crate-type=lib
--emit=obj and uses GNU ld -shared -Ttext=0x4552770
--section-start=.got=0x64dfb50. Only the Rust object enters the linker.
object.hex is the unlinked section with 439/459 matching bytes. All
20 differences occupy five memcmp GOTPCREL fields with addend -4.
placed.hex is the linked .text section at offset zero. The script
checks all five destinations and both dynamic GLOB_DAT records.
The target import is memcmp@GLIBC_2.2.5. Redirecting the GOT by eight
changes five displacements. Flipping the first opcode also fails equality.

## Results and limitations

Controller candidate node115-staking-voter-search-4552770 in body.json,
459/459 raw linked bytes, no normalization. Attribute to rust-alloc
dependency coverage. The helper is shared with other callers. No claim
of exclusive staking ownership, nominal type recovery, libc implementation
identity, enclosing caller identity or full gate. Next resolve the epoch
entry handoff at 0x368c03e and 0x368c048.
