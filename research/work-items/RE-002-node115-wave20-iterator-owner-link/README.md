# RE-002 · Iterator references in Rust enum owners

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can a separate caller predict the iterator placement in an enum
destructor? The [independent report](linked-comparison.json) identifies
150 full predictions from fresh evidence. Of these, 132 upgrade
previously finite results. Only 18 add new coverage to the union of
independent and finite matches.

| Original status | Placement here | FDEs | Bytes |
| --- | --- | ---: | ---: |
| Finite | Independent | 132 | 23,643 |
| Witness | Independent | 18 | 2,934 |
| Witness | Finite | 27 | 6,351 |

The [earlier enum packet](../RE-002-node115-wave20-enum-link/) used
45 of the 519 iterator wrappers as witnesses. This replay partitions
those 45 by the same original order and checks membership against
the 394 previously finite and 80 previously independent IDs. The
previous predictions, trial results and caller operands do not enter
the new placement rule. [Replay](rebuild.py) excludes **all 519** starts
from the witness and helper pools. The direct input is the locked
[Wave 20 B harness](../RE-001-node115-wave20-unattributed-b-census/)
at `89c90ff4a905403e50b34e2b739516c263c65c4d` with original rust-core
IDs, symbols and complete release ThinLTO sections.

## Evidence and controls

Decode the zeroed compiler sections with GNU objdump. A first attempt
misread a load of the deallocator slot in the longer sections as a
call. Require a GOT call or tail jump with the actual sdallocx
relocation. Recognize local shift, multiplication, scaled-address and
register-copy forms setting rsi in the preceding 14 instructions.
The resulting multiplier is a candidate stride. This local pattern
does not model general Rust data flow.

Separately validate the [allocator and unwind replay](../RE-002-node115-alloc-vector-link/)
and the existing [249 iterator candidates](../RE-002-node115-btree-drop-placement/).
Inspect disjoint FDEs that call a measured wrapper and at least one
possible iterator. Require the same allocation multiplier at a
deallocator reference no more than 96 bytes before a direct iterator
call. That criterion alone makes a false singleton prediction at
`0x4231990`, retained in the [finite report](finite-comparison.json).
Also require a clear of edx in the preceding 12 instructions and at
least two zero stores to stack slots in the preceding 160 bytes,
consistent with initialization of the iterator state. Require one
distinct candidate across all qualifying references. 163 separate
owners identify 36 distinct bindings. These empirical filters were
developed on this binary. They need independent testing on other builds.

Freeze all candidate sets before comparison. The [independent archive](linked-code.bin)
matches 26,577 bytes, up from 25,384 prior unlinked positions. For the
remaining 27 held-out callers, 6,723 full trials yield one placement
per caller in the [finite archive](finite-code.bin), matching 6,351
bytes, up from 6,058. All 262 previous finite results without a new
prediction remain finite and are listed without further credit.
Every matched section starts with zero compiler fields, adds the
signed addend to the binding and subtracts the field VA. No bytes
are masked. Replacing the iterator address breaks all 177 matches
and changes 758 positions. Replacing sdallocx with memcmp changes
437 positions. Exact type identity, the complete callee graph and
whole-node equivalence remain open.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-wave20-iterator-owner-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_wave20_unattributed_b_115.py -v
```

Use `--evidence-root` for a separate Wave 20 research/work-items
directory and `--deps` for saved release objects. No captured program
ran. Rust material retains its [copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
