# RE-009 #3923 · Rayon lists of owned rows

Which library operations explain the three 348-byte wrappers in the ABCI
[working inventory](../RE-009-node115-abci-mapped-inventory/inventory.tsv)?
This packet compares Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 597fd25ee011f472f53e2c5fe79b3676042bf8a7. All nine comparisons
are library specializations allocated to abci. The application owner is open.
The bridge calls into 0x4d53a50, a risk inventory lead. No gate changes.

## Evidence

Original ELF virtual addresses, ends exclusive. [census.json](census.json)
records each call site and its bytes in routes, FDE coordinates, decoded
external references, raw comparisons, object relocations and frame records.
[bodies.bin](bodies.bin) stores the unplaced Rust function bodies.

| Caller site | collect_vec_list | Inner collector | Driver | Bridge |
|---|---|---|---|---|
| 0x50fdff5 | 0x5b32e20..0x5b32f7c | 0x564bdc0 | 0x5b3da10 | 0x5b355d0 |
| 0x50fd2a6 | 0x5b32f80..0x5b330dc | 0x564bf70 | 0x5b3dc90 | 0x5b3a940 |
| 0x50fc532 | 0x5b330e0..0x5b3323c | 0x564b900 | 0x5b3d790 | 0x5b37760 |

Each wrapper loads the count at input +16 and calls its collector at +0x4b.
At +0x6e zero output length takes the empty-list path. Nonempty output
allocates one 40-byte node, puts the vector in it, sets both ends to the
same pointer and writes list length 1. The empty path releases spare storage
using capacity times 136. The three bridges move a 20-byte key and step the
output by 0x88. The callback and the rest of each row are opaque in
[rows.rs](rows.rs). The 20-byte address interpretation is inferred.

| Cleanup FDE | Rust correspondence | Evidence for selection |
|---|---|---|
| 0x562b200..0x562b304 | drop list node | each wrapper +0x13b |
| 0x567a320..0x567a499 | LinkedList drop | each wrapper +0x143 |
| 0x5b0da90..0x5b0db55 | drop row slice | both calls in reducer 0x5adf9c0 |
| 0x5b0fdd0..0x5b0fed4 | drop row vector | each wrapper +0x126 |
| 0x5b131a0..0x5b132a4 | drop ListVecFolder | 0x5b39eaa in the alternate bridge 0x5b399f0 |
| 0x5b6d160..0x5b6d21f | CollectResult drop | each inner collector +0x171 |

The alternate bridge calls the same 0x4d53a50 and both list cleanups.
The slice and CollectResult loops use a 136-byte stride, nested vector
capacity/pointer/length at +24/+32/+40 and a 144-byte inner stride. Each
nonempty inner allocation uses the size and pointer at +32/+40 of that
inner row. The probe uses a byte vector for that allocation. The labels for
the three 260-byte cleanups are contextual inferences. All three compiled
types match the same six FDEs. The other hits 0x4deb3c0, 0x4f2e2a0 and
0x51b49f0 lack this caller evidence and are excluded. Each retained FDE is
counted once, including when several probe symbols qualify.

## Implementation and comparison

Two builds for each profile reproduce all nine selected complete ELF
FDEs against whole STT_FUNC sections. Zero are raw-equal. 2,451 of 2,589
bytes agree raw and 2,421 of 2,421 agree outside 42 four-byte fields.
Only ET_REL PLT32 and GOTPCREL operands with addend -4 are masked.
The script checks each direct destination or GOT slot and RELATIVE addend,
including malloc, sdallocx, allocation failure and cleanup panic. It checks
_Unwind_Resume against the import and compares frame rules and LSDA after
binding rust_eh_personality to 0x5cad7b0. Placement uses observed target
destinations and tests consistency only. No vtable binding is claimed.

Changing one bit at every byte position fails placement, and only field
positions survive masked comparison. A swapped inner collector survives
the mask and fails placement. Shifting the nested Vec eight bytes while
preserving both strides fails five cleanup comparisons. The Rust tests
exercise zero, singleton, two and 257 rows and unwind during projection.
They exercise the independent model only.

## Reproduce

From the checkout root with Python 3.12 and repository requirements on
Linux x86-64. [offline.log](offline.log) records the comparison run.
Only the independent tests execute. The existing locked, vendored risk
probe supplies Rayon 1.10.0, rayon-core 1.12.1 and tikv-jemallocator.
The verifier builds these offline with a fresh Cargo home, or accepts
the same release/deps directory via --deps. It compiles rows.rs as run.rs
with rustc 1.95.0, LLVM 22.1.2, edition 2024, opt-level 3, overflow checks
enabled, PIE relocation model, staticlib, save-temps and ThinLTO. Four
codegen units expose the wrapper, five the folder, eight the remaining
cleanup functions. These are probe settings.

```sh
d=research/work-items/RE-009-abci-row-lists
rustfmt +1.95.0 --check --edition 2024 "$d/rows.rs"
python3 -Bu "$d/verify.py" >work/rows-check.log
cmp work/rows-check.log "$d/offline.log"
tmp=$(mktemp -d "$PWD/work/row-deps.XXXXXX")
CARGO_HOME="$tmp/home" cargo +1.95.0 build -q --release --offline --locked -j4 \
    --target-dir "$tmp/deps" --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml
bash "$d/test.sh" "$tmp/deps/release/deps"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

On the baseline with the packet added, run `bash "$d/register.sh"` then
`make catalogue` for registration. The repository census tool checks the
delta before the script routes it to fp-abci.json.

## Remaining gaps

The four-unit inner collector measures 400 bytes against 424. The driver,
bridge, reducer, callback, allocator bodies, indirect behavior, runtime
state, exact payload types and whole-ELF identity remain open. Next check
whether a separate indexed producer boundary preserves the collector's
40-byte capture and its cleanup on reserve failure.
