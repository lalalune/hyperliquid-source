# RE-001 #3929 · EVM pool trim order at 0x4374920, 0x435be40 and 0x42db960

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses with exclusive ends. Source baseline
7abdf5971d plus the [replacement and growth packet](../RE-001-node115-evm-pool-replace/).

## Evidence

At 0x421210e the trim function 0x42119d0 calls the short insertion
sort directly. Its other path at 0x4212172 uses slot 0x64e91d8
to reach 0x36ef0f0. That wrapper calls 0x3dfa9e0 at 0x36ef1aa.
Four edges from there go through 0x64e98d0 to 0x42db960. This
quicksort jumps to the same insertion sort at 0x42db9bd, calls the
recursive pivot selector at 0x42dbb6e and jumps back to 0x3dfa9e0
at 0x42dc81d. [Raw results](records.json) retain the paths, exact
call or jump bytes, FDEs, compiler relocations and both comparison
inputs. [bodies.bin](bodies.bin) holds the three compiled bodies.

| Complete FDE | Function | Equal raw | Equal outside compiler fields |
|---|---|---:|---:|
| 0x4374920..0x437505a | insertion_sort_shift_left | 1834/1850 | 1834/1834 |
| 0x435be40..0x435c208 | median3_rec | 956/968 | 956/956 |
| 0x42db960..0x42dc853 | quicksort | 3753/3827 | 3751/3751 |

All three are rust-core dependencies. They consume the 384-byte layout
whose growth at 0x43bc750 was recovered in the preceding packet.
None changes the first-party denominator. No raw twin of any
complete body exists among the FDEs. CFI agrees outside pointers and
padding. None has an LSDA. All four insertion displacements
reach the memcpy slot at 0x64df508 and the three pivot calls reach
the pivot itself. Quicksort adds 19 operands including ten memcpy
sites, the recursive slot, and two panic slots leading to 0x1680e80
and 0x16817e0. The cold path uses the bytes `mid > len` at 0x7c95f1.
Both 24-byte locations at 0x64840d0 and 0x64840e8 agree including
the referenced compiler path at 0x440d59 (stable/quicksort.rs,
77:31 and 71:23). Panic helper names come from compiler symbols.
Their target bodies are outside the comparison.
Each mask is a four-byte PC32, GOTPCREL or PLT32 field
with addend -4. Every single-position bit flip including the operand
fields, shifted starts and truncated bodies fail combined comparison.

The frozen [path list](../RE-001-node115-evm-pool-replace/paths.tsv)
has five unallocated destinations rooted at 0x42119d0. These three
functions and 0x43bc750 resolve four as dependencies. Only 0x3dfa9e0
remains in this subset. Subtracting the four resolved starts leaves
467 EVM paths and 2,505 paths over 2,190 distinct starts across the
seven components, holding all other assignments fixed. This subtraction
does not establish ownership of any remaining path.

## Interpretation

[sort.rs](sort.rs) orders by descending u64 at +336, then ascending
optional tip. For instance 0x4374b5d loads the word at +336 and
0x4374b69 compares the preceding row's corresponding word. The fee
subtraction uses a u64 base and a u128 price. Borrow gives None.
Tags at least two cap the difference by the priority fee. The
[queue](../RE-001-node115-evm-pool-queue/) supplies the same fee
accessor. The trim caller reads the account at 0x4211d77.
One success path loads result +72 at 0x4211de4. Absence and
observed error paths supply zero. The five signed offsets at 0x7c761c
lead to transaction loads at +112, +104, +120, +136 and +120 in tag
order. At 0x4211e80 unsigned subtraction selects 100 on borrow and
stores the difference or fallback at row +336. These loads agree
with the nonce interpretation. The shared table arm stays inside
the caller and contributes no separate function.

Lengths zero and one skip sorting. Lengths 2 through 20 use insertion
and 21 or more use drift. At 0x4211f9b the counter starts at 5,001.
The loop at 0x4211fb0 decrements it before testing for zero, checks
for an empty vector and pops from the back. At most 5,000 rows
return to 0x4212270 with the trim flag clear. That favors smaller
differences and then larger tips, reversing the order of equal keys
as well. These are static caller observations and an interpretation
of the matched key. There is no compiled comparison of the caller.

The outer variant in [build.sh](build.sh) uses
`Reverse((delta, Reverse(tip)))`. Two builds using separate locked
dependencies give identical selected objects. The equivalent
`(Reverse(delta), tip)` expression matches the first two functions
but produces 3,824 quicksort bytes. This distinguishes code generation
without proving the original source spelling. Making the tip helper
private and inline produces 1,600
insertion bytes but still matches the pivot. Switching the first key
to ascending preserves both lengths and fails at three and six
unmasked positions respectively. It produces a 3,827-byte quicksort
that fails at twelve positions. In the matching build drift
is 2,472 versus 3,615 and the wrapper is 237 versus 263. No new
credit for those functions. The full sort chain, allocator and
trim caller remain open. Next test cross-crate imports for drift.

## Replay

From repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0. Rust 2024, opt-level 3, overflow
checks, 16 codegen units, cross-crate ThinLTO. Compile only.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-trim-order
bash research/work-items/RE-001-node115-evm-pool-queue/build.sh
bash "$p/build.sh"
python3 -B "$p/replay_sort.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

Use --cache only after scanning this digest. Regenerate with
--write --register and make catalogue.
