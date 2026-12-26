# RE-009 · #3923 · Compiling the two apply_block layouts

Component abci, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

## Result

[One Rust body](apply.rs) compiles for both state layouts. This takes
the [offline emulation](../RE-009-i3923-apply-block-emulation-115/README.md)
and the [behavior model](../../../src/node115-abci/src/apply_block_115.rs)
as inputs. Each comparison covers a complete indexed FDE and a complete
unlinked compiler function. Both are extent mismatches. Neither receives
aligned byte credit, a relocation mask or a gate change.

| Node address | Node bytes / instructions | Rust bytes / instructions | Selected call sites | Edges including entry and return |
| --- | ---: | ---: | ---: | ---: |
| 0x5a04e40 | 6,072 / 1,183 | 6,432 / 1,301 | 21 | 44 |
| 0x5a06600 | 6,326 / 1,247 | 6,500 / 1,306 | 25 | 56 |

## What was checked

The [verifier](verify.py) decodes both node functions and both Rust
sections. It identifies selected node calls by direct destination or
RIP-relative slot and compiler calls by ELF relocation symbol. A compiler
can load a function address once outside a loop. The verifier tracks
such loads in callee-saved registers and intersects origins at joins.
It limits call selection to the range before the first cleanup pad in
each function's own exception table.

For each selected call, start at its return address and follow both
branches until the next selected call, return or trap. Apply the same
walk at function entry. The sets of next calls agree at each starting
point for each layout. These are static normal-flow edges. Unselected
calls fall through, no predicates are solved and unwind edges are
excluded. This can include infeasible paths. The test does not compare
the entire control-flow graph.

For example, insertion can lead to another insertion, disposal of a
replaced element or the summary call. The mismatch save has no path to
a normal return. Both history splits can precede post-processing. The
larger layout adds four conditional timing calls with stage arguments
1 through 4. The five layout-specific role pairs are pinned separately.

| Role | Compact | Expanded |
| --- | --- | --- |
| Begin | 0x5483850 | 0x5483f50 |
| Apply actions | 0x5486610 | 0x54864a0 |
| End | 0x54897e0 | 0x5486720 |
| Post | 0x5a07ec0 | 0x5a08720 |
| Save on mismatch | 0x4e4a740 | 0x4e46e40 |

Other checks cover the feature comparison at +0xb9a or +0x170a,
freeze field accesses before begin and after post (+0x10e8 or +0x1c58
and the following word), a locked counter increment at +0x10 and the
timing argument at +0x12a0. In each decoded function 18 stores through
rax between post and return cover offsets 0 through 248 exactly once.
The final byte store is at +248. This checks output coverage, not
the source values of those stores.

[records.json](records.json) contains section hashes, selected call
offsets relative to the function start, next-call sets, first pad
offsets, output stores and actual compiler relocations. The two binary
files contain only the Rust compiler's unlinked function sections.

## Limits and reproduction

Field names and the extern Rust signatures are projections. Payload
niches, resource ownership, type identities and formatting are not
recovered exactly. The logging interface is a boundary and allocator,
panic and drop paths differ. There is no link to a live implementation.
The mismatch path contains the observed filename literals only. Neither
the node nor the generated object is executed. Catch-up at 0x2d23610
remains separate.

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and a writable work directory:

```sh
p=research/work-items/RE-009-i3923-apply-block-pair-115
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_apply_block_pair_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The rebuild reuses the maintenance thread allocator projection and
checks two clean object builds, including the relocation tables.
Controls change a callee, swap split roles, alter hoisted pointer
relocations, remove an edge, change timing arguments and move the
final result byte. The next comparison should isolate the payload
and merged iterator drops, which are separate calls in the node.
