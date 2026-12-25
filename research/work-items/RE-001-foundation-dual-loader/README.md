# RE-001 #3906 · Two B-tree bulk loaders with nested cleanup

Foundation allocation, rust-alloc dependency. Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 435cc5d468. Can the published Rust BTreeMap implementation reproduce
both complete bulk_push functions and distinguish the element layout
inside each cleanup loop?

## Observations

ELF virtual addresses, exclusive ends. The .text E8/E9 search validates
the following direct calls at instruction boundaries in caller FDEs.
[census.json](census.json) records the raw call bytes, FDEs, unwind
comparisons, operand destinations, helper bodies and raw differences.

| Full target FDE | Caller → call site | Raw | Outside operand fields | LSDA |
|---|---|---:|---:|---:|
| 0x1cee690..0x1cef260 | 0x23a1a30 → 0x23a1b08 and 0x23b8640 → 0x23b872e | 2864/3024 | 2860/2860 | 92 |
| 0x1d1fe70..0x1d209c8 | 0x23b4e80 → 0x23b4f72 | 2772/2904 | 2768/2768 | 96 |

At 0x23b866c the caller first invokes the [deque
collector](../RE-001-foundation-deque-collect/) at 0x237cd20.
It allocates 0x748 bytes and scales the end pointer by 0xa8. The
loader itself advances by 0xa8 at 0x1cee7f6, compares eight key bytes
at 0x1cee8dc and frees queue storage with multipliers 16 and 40
at 0x1cee962 and 0x1ceea21..0x1ceea25. The alternate paths call two
different dying_next functions at 0x1cee996 and 0x1ceea76.

The other loader asks 0x266b3c0 for the next pair at 0x1d2007f.
At 0x1d20374 it drops the iterator then tests the pending key
against signed minimum plus two. The cleanup starts at row +40,
checks capacity eight bytes earlier and advances by 144 at 0x1d203d0.
The last unwind call at 0x1d209b3 reaches the
[210-byte sorted iterator drop](../RE-001-node115-dedup-iter-drops-p02/)
at 0x1c5a210.

## Implementation and comparison

[main.rs](main.rs) uses a u64 key and two inner L1Maps followed by
96 opaque bytes. The inner key widths are 8 and 32 with u32 values.
[strings.rs](strings.rs) uses the prior drop layout, a String key
and a 112-byte value containing a vector of rows with a String at +32.
Both instantiate the repository's L1Map insert. These are layout
inferences. The earlier [library probe](../RE-001-node115-alt-l1map-library/)
also reproduces the second caller with an opaque value, so the caller
alone does not establish nested ownership.

Two clean compilations per positive probe agree on object hashes.
Two distinct complete STT_FUNC bodies qualify, zero raw-identical
and zero unmatched among these two roots. 5636/5928 bytes agree raw,
5628/5628 outside 75 four-byte PC32, PLT32 or GOTPCREL operands
with addend -4. The verifier checks their destinations, symbol
consistency, instruction forms, imports, GOT resolutions, assertion
data and node.rs source locations. CFI and 188 LSDA bytes agree.
The first body has a masked peer at 0x4cf8ae0 outside the lane
with different call targets. It receives no credit.

Six of seven direct non-runtime calls in the first loader and all
five in the second reach helpers whose bodies match outside operands.
The first loader's call at 0x1ceee3f reaches 0x2827840. The compiled
tuple iterator advances rdi by eight at +41 before calling Value
drop. The target passes the entire row to 0x2783460 instead. The
tuple version differs at +41..+47, 163/194 raw. A separate two-unit
probe exposes whole-row drop and matches 0x2827840 and 0x2783460
outside fields, 170/194 and 334/362 raw, with equal CFI and LSDA.
This leaves the original symbol binding open. No helper registration.
The exploratory two-unit loader build also selected a different
0x1c5cd80 candidate (100/362 raw). The four-unit loader's referenced
symbol qualifies at 336/362 raw.

[offline.log](offline.log) records rejection of every single-bit
change, every relocation redirect and one-byte boundary shifts and
length changes. Import limits 100 and 145 give 2734 and 4822 bytes
for the first root. Replacing the String key with 24 bytes preserves
pair size but gives 3024 bytes, only 350 raw against the first root.
No direct vtable operand identified. Indirect callers, deeper helper
bindings, linked exception metadata, allocator and runtime implementations
and exact application types remain open. No gate change. Next compare
the 433-byte promotion at 0x23b8640 with the same two-map layout.

## Reproduce

Linux x86-64 CPUs 0–4, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, Capstone 5.0.7, pyelftools 0.33,
GNU objdump 2.42. Run from the repository root. [build.sh](build.sh)
uses the sysroot, borrowed MIT L1Map and allocator model, opt-level 3,
overflow checks, four codegen units for the loaders, ThinLTO import
limit 120 and object output. No captured or probe program runs.

    p=research/work-items/RE-001-foundation-dual-loader
    d=$(mktemp -d work/dual-loader.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x1cee690 --stop-address=0x1cef260 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x1d1fe70 --stop-address=0x1d209c8 artifacts/node/115/hl-node

To regenerate use --write after the build directory on the census
command, then python3 -B "$p/register.py" and make catalogue.
