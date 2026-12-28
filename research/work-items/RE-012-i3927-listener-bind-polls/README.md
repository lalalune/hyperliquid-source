# RE-012 #3927 | Both standalone listener bind polls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is only read as an ELF file. No listener is run and no socket is opened.

## Result

Can one Rust model account for the descriptor spill and the two different
exception paths? The [direct consumers](../RE-012-i3927-bind-poll-consumers/)
produce 2,732 bytes. Reordering independent compiler values accounts for
the ten-byte difference on B. Separating the sentinel test and limiting
tail duplication additionally reproduces A. Both comparisons cover complete
FDEs, all instruction bytes after explicit placement and all local switch cells.

| Poll | FDE, exclusive end | Bytes equal before placement | Fixed bytes | Fields | Placed bytes equal | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| A | 0x2a64130..0x2a64bd7 | 2,381 | 2,371 | 89 | 2,727 | 32 |
| B | 0x2b905a0..0x2b91042 | 2,380 | 2,370 | 88 | 2,722 | 31 |

The [prior 2,429-byte source](../RE-012-node115-listen-bind-current/)
remains in each registry row as `prior_candidate`. It still fails the
extent check. The integrated networking crate is unchanged.

## Reconstruction

[compiler.py](compiler.py) runs the existing offline build in a temporary
tree and requires its baseline and both consumer experiments to finish.
It selects the one bind poll definition in the post-ThinLTO module. LLVM
23.1.5 must first reproduce the exact unplaced rustc 1.95.0 consumer body.
Both variants reuse the complete module with the changes below. The build
reads no target instructions and sets no physical registers.

* At six joins a 64-bit registration value and 32-bit descriptor have
  parallel PHIs. Each pair has the same predecessors. The transformation
  exchanges the definitions and renames every corresponding use. The loads
  and stores retain their original order. At B+0x89f the registration
  value now stays in r14 and the descriptor moves to rsp+0x6c. At +0x730
  the poll writes the value, reloads the descriptor and writes it at
  future offset +0xb0.
* The original capacity load carries LLVM range [0, 2^63+1). Within that
  range signed greater-than-zero is equivalent to excluding zero and
  2^63. A makes those tests explicit, removes the range annotation on
  that load and uses `-tail-dup-size=1`. A+0x437 and A+0x53e both call
  the unwind resume entry. B has one call at +0x522. The settings are
  reproducible build choices. Original compiler flags are unknown.
* The [boundary test](../../../tests/test_node_runtime_listener_bind_polls_115.py)
  evaluates both compiled and target predicates on 0, 1, 2^63−1, 2^63,
  2^63+1 and 2^64−1. At the last two inputs A reaches the deallocation
  setup and B bypasses it. These are synthetic control values outside
  the compiler range. No allocator is called. The model does not establish
  that the node can produce such a capacity.

The [prior unwind analysis](../RE-012-i3927-node-runtime-ownership-bind-unwind/)
identifies the two descriptor close paths. The [terminal-state trace](../RE-012-i3927-node-runtime-ownership-terminal-unwind/)
identifies each resume byte. This comparison retains the wildcard address,
two ordinary consumers, private Tokio export and opaque descriptor word 11
from the diagnostic build. The meaning of 11 remains open.

## Placement and limits

[compiler.json](compiler.json) retains both unplaced bodies, relocation
names and addends, literal data, switch addends and unwind records.
[bindings.json](bindings.json) maps symbols to address, relocation kind and
GOT target for each copy. These addresses come from the corresponding
#115 operands, paired in instruction order and checked against the prior
call and data traces. This is target-assisted placement. It does not
predict independent linker layout.

[verify.py](verify.py) writes only compiler-declared zero rel32 fields
using symbol address plus addend minus field address. It checks local
direct entries against FDE starts, checks the resume stub separately,
and resolves GOT slots through ELF relocations including both imported
close calls. The comparison uses no text masks. It also checks FDE length,
CIE with its link-time personality pointer blanked, personality identity,
CFA program, LSDA and types with the existing unwind reader. Rebuild
comparison permits a bijective rename of path-dependent Rust hashes,
ThinLTO suffixes and anonymous compiler IDs. The four anonymous external
declarations must retain their types. There is no claim of matching
helper bodies, source locations, vtables or the whole ELF.

[placed.bin](placed.bin) concatenates A and B. [tables.bin](tables.bin)
holds 84 switch bytes then 14 port bytes per poll. The switches start at
0x603058 and 0x607308. Each set contains 4, 4, 5, 4 and 4 entries with
its own base for each table. Every destination must be an instruction
boundary. The [port trace](../RE-012-consensus-listener-port-115/)
identifies 0x607018 and 0x60f8f2. All seven local literal sections per
poll agree. Only the two port lookups and ten switches receive new data
windows. [records.json](records.json) stores each placement and table.

## Evidence

Change types: non-ui

Test results: Linux x86-64 starting on `d8537d1a34013f411d2c10a2938c8788f50a4b40`.
See [offline.log](offline.log) for the clean build, checks, updates from
main and the separate repository verification failure.

Proof of change: The same Rust build records the 2,732-byte control and
the two exact placed comparisons above. Tests change a spill slot, a
dispatch destination, a relocation, a port, a symbol, a PHI input and
unwind data. The [inventory](../RE-012-node115-node-runtime-function-inventory/)
and [relocation audit](../RE-012-i3927-relocation-audit/) track the
remaining gaps. Identity stays open.

Runtime logs: [Offline results](offline.log). Reproduce from the repository
root with the prior probe's cached dependencies and LLVM 23.1.5.

```sh
p=research/work-items/RE-012-i3927-listener-bind-polls
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_listener_bind_polls_115.py test_node115_listen_bind_current.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Omit `--rebuild` to replay saved objects. `--write` regenerates the
placed results and comparison records from those objects.
