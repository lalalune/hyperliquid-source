# RE-009 #3923 · Which address row survives replay map construction?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e8398345f8ca27a2cc60595f7031bc1f887f523a. Component abci.
One new shared first-party constructor on the replay path. No gate changes.

## Evidence

The [timer probe](../RE-009-abci-replay-timers/timers.rs) left
`external_collect` opaque. The [handoff model](../../../src/node115-digest-reference-handoff/lib.rs)
counts distinct addresses without choosing among duplicate values.
In the Rust reconstruction the **last whole row in input order wins**
for each equal 20-byte key. This depends on the stable sort and the
swap before removing a duplicate. It says nothing about how remapping
at 0x5b7a830 chooses the input order.

Original ELF VAs and complete .eh_frame FDEs follow. Each source
comparison uses one complete STT_FUNC in a saved post-ThinLTO object.

| Range, end exclusive | Operation | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x4dc0330..0x4dc0459 | Map constructor | 273/297 | 269/269 |
| 0x5b2d7c0..0x5b2d9b3 | Vec dedup_by | 499/499 | 499/499 |
| 0x5166d60..0x5166ef2 | BTreeMap from_iter | 368/402 | 366/366 |
| 0x5801ca0..0x5801e18 | VecDeque shrink_to | 351/376 | 344/344 |
| 0x53e6aa0..0x53e6c37 | Insertion sort | 403/407 | 403/403 |
| 0x4f3b0f0..0x4f3b1e7 | Stable driftsort_main | 220/247 | 219/219 |

[Raw compiler bytes](bodies.bin), [FDEs, callers, frames, relocations,
differences and negative builds](census.json), [offline output](offline.log).

At 0x5151bff, 0x51526ff, 0x57d4348 and 0x57d4968 the four timer
callbacks call 0x5b7a830. Their next calls, at 0x5151c16, 0x5152716,
0x57d435f and 0x57d497f, reach 0x4dc0330. The staking decode path at
0x5ad0b5f shares this constructor. Allocation to abci follows the four
replay uses and does not imply exclusive ownership or original module names.

The constructor skips sorting below two rows. At +0xbf it compares
the length with 21. Lengths 2 through 20 use the insertion sort, whose
memcmp at +0xc1 receives 20 in edx. Larger inputs use GOT slot 0x64e8640
resolving to 0x4f3b0f0. At +0x2e the constructor calls the raw-equal
compactor. Its first comparisons (+0x20..+0x52) cover 16 plus 4 bytes
at a stride of 96. The swap at +0x62 and later swaps at +0x177 move
six 16-byte blocks. The new length is written at +0x1ee. Only then
does the constructor compare against 64 at +0x3e. Up to 64 distinct
keys take the deque path, with minimum capacity zero passed to shrink_to.
The tree path writes the high-bit niche to the first word at +0x7b.

## Implementation and comparison

[base.rs](base.rs) and [run.rs](run.rs) use Rust 1.95.0 and the
MIT [exchange probe's shared generic technique](../RE-010-i3919-exchange-l1map-from-rows/README.md).
An upstream instantiation of the same sort resolved the direct-call gap
recorded in [the earlier validator probe](../RE-005-node115-serialization-l1map-validator-decode/README.md).
The nine-word value is an opaque layout representative. The key size,
row stride, comparison, duplicate policy and representation boundary
are supported by the comparisons. The concrete type and build partition
remain inferred.

Two builds agree on all six comparisons. One raw-equal and five
relocation-qualified bodies total 2,114/2,228 raw bytes and 2,100/2,100
outside 32 fields. The five helpers are already registered dependencies.
Only the first row adds credit. The only masked fields are four-byte
PLT32 and GOTPCREL displacements with addend -4. For the constructor
these are +0x2f, +0x6d, +0xa0, +0xd3, +0xe6, +0x11d and +0x125.
Every decoded destination is checked against the symbol role and the
recorded address, including sized free and unwind resume. Reapplying the
observed addresses restores exact bytes. This checks bindings without
predicting linker layout. No vtable references occur in the constructor.
Personality binds to 0x5cad7b0. All LSDA bytes agree. The long sort
object has four extra CFA padding bytes. The other five frames agree.

The 297-byte FDE census also hits 0x2dafd30, with four different direct
destinations. It receives no credit. All 269 non-field low-bit changes
fail comparison. The 28 field changes pass the mask and fail destination
readback. Without the upstream instance the direct sort gives 296 bytes.
Changing the cutoff to 63 changes only +0x41 outside the fields.
Keeping the first duplicate gives 536 bytes. Local Rust tests exercise
empty, singleton, short and long sorts, duplicate runs and 65 rows
collapsing to 64 keys. They check the model only.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools and rustc 1.95.0. Only the independent tests execute.
Neither the captured ELF nor the probe cdylib is loaded.

```sh
d=research/work-items/RE-009-abci-replay-map
rustfmt +1.95.0 --edition 2024 --check "$d"/*.rs
rustc +1.95.0 --edition=2024 -O -Coverflow-checks=yes --test "$d/boundaries.rs" -o work/replay-map-tests
work/replay-map-tests
python3 -B -m unittest tests.test_replay_timer_delay_pointer_115 tests.test_replay_timer_tree_pointer_115
python3 -Bu "$d/verify.py" >work/replay17.log
cmp work/replay17.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier uses the existing batch runner's empty Cargo home,
four jobs and `cargo +1.95.0 build -q --release --offline --locked
--target-dir <temp>/deps --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml`
for vendored tikv-jemallocator. Both rustc commands use
`+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings
-Ccodegen-units=8 -Csave-temps --out-dir <dir>`. The first adds
`--crate-type=rlib -Clinker-plugin-lto <dir>/base.rs`, the second
`--crate-type=cdylib -L dependency=<deps> --extern tikv_jemallocator=<rlib>
--extern base=<dir>/libbase.rlib <dir>/run.rs -Clto=thin`.
See [verify.py](verify.py) for path resolution. Use `--write` to
regenerate comparisons. To register from the pre-change registry run
`bash "$d/register.sh"` then `make catalogue`.

## Remaining gaps

The linked helper comparisons leave deeper calls, allocator behavior,
symbol placement and complete exception and data dependencies open.
In exploration, 0x4f50b70 qualified at 1,889 bytes but its quicksort
child at 0x4e9ad30 compiled to 2,070 versus 2,054 bytes. No separate
credit for either. Next reconstruct the 0x5b7a830 input iterator to
determine whether different records can map to the same address.
