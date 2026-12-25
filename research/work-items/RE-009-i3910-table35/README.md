# RE-009 #3910 · EVM database table helpers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the Rust key builders and persisted-value decoder wrappers predict
their remaining references with all six functions and their unwind
records hidden at once? The complete predictions match 2,350 bytes and
six unwind records. The private code and data placements rely on the
compiler and linker conditions below.

| EVM interval start | Role in the harness | Earlier raw bytes | Remaining fields before | New raw bytes | Compiler fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x3d47d20 | Address and big-endian slot key | 386 | 7 | 411 | 14 |
| 0x3d47ec0 | 32-byte key | 316 | 8 | 345 | 15 |
| 0x3d48020 | Address key | 318 | 8 | 347 | 15 |
| 0x3d48180 | U256 decoder wrapper | 378 | 12 | 417 | 15 |
| 0x3d48330 | Account decoder wrapper | 398 | 12 | 437 | 15 |
| 0x3d484f0 | Contract decoder wrapper | 353 | 12 | 393 | 15 |
| **Total** | | **2,149** | **59** | **2,350** | **89** |

The [previous EVM rows](prior.json) retain the entire
[wave-two evidence](../RE-011-i3918-evm-relocations-wave2/) and original
[table-probe comparisons](../RE-015-node115-evm-db-table-helpers/).
This adds 201 raw matches without changing ownership or counted extent.
The Storage twin of the 32-byte key at 0x57c4710 is outside the six rows.

## Independent sources and holdout

[unit.bin](unit.bin) is the complete compiler-produced post-ThinLTO object
containing all six Rust functions. The original
[harness](../RE-015-node115-evm-db-table-helpers/harness/) was built
offline with four dependencies taken from the project's vendor directory.
[build.sh](build.sh) checks the package names, versions and dependency
edges against the original lock. As in that probe, the bindings-only
RocksDB stand-in generates declarations and leaves C++ imports unresolved.
The harness binary is never run.

[objects.py](objects.py) checks whole STT_FUNC sections against the
original linked Rust bodies outside the original emitted fields. Every
field starts as four zero bytes in this ET_REL. Its signed addend is −4.
Each predicted operand is S + A − P in little endian. P is the field
address and S is the selected code entry, data address, GOT slot or PLT
entry. The input sections avoid the adjusted section addends in the
older `--emit-relocs` output. The original and fresh compiler symbols and
section order can differ. No order is assumed among the six functions or
among their three jump tables.

[sealed.py](sealed.py) authenticates the image, covers
`[0x3d47d20,0x3d48680)` including alignment gaps, erases each FDE record,
removes its search-index entry and rejects reads of the covered code.
The fixed six starts and their index metadata locate these intervals.
[replay.py](replay.py) runs [the inference](infer.py) twice with distinct
fills. It requires identical plans, witnesses and bytes before it restores
the image, authenticates it again and opens the earlier EVM comparisons.
This is a retrospective prediction on a known binary. Earlier studies
informed the hypotheses. The selection does not use the six recorded
destination lists, target digests of the six bodies or their instructions.

## How the operands are selected

* The three [point-read builds](../RE-015-node115-evm-db-table-reads/)
  each have a unique match among the remaining FDEs. The slot read at
  0x3d48700, contract read at 0x3d48830 and account read at 0x3d48970
  point into the six withheld entries. They independently agree on
  concat 0x3d9e820 and the two-vector cleanup 0x3d54580 among two and
  119 matching bodies. Both [store objects](../RE-011-node115-evm-table-store/)
  match uniquely and corroborate those two callees, both allocator slots
  and memcpy. The dynamic tables supply memcpy and the unwind PLT entry.
* The unplaced [account compiler object](../RE-009-i3910-account-link/compiler.json)
  matches uniquely at 0x3262b90. Its typed Uint deserializer tests the
  human-readable flag at +0x24. The zero arm calls the binary reader at
  field +0x25. That symbol is used at +0x43e in the account reader.
  The observed disjoint account call identifies 0x3151e90 among three
  copies of the 2,066-byte binary reader. One of six matching typed Uint
  wrappers reaches that same copy. The [checked contract object](../RE-009-i3910-contract-decoder/bodies.bin)
  has one 834-byte match at 0x3916520. Its field offsets and types are
  checked against the historical compiler projection after unsealing.
* The compiler fingerprints for allocation failure, panic during cleanup,
  Base64 encoding, error Display and format_inner each have a single
  matching FDE after excluding external fields. The 398-byte
  [archive decoder](../RE-009-i3910-index-reference/object.bin) independently
  gives the same error formatting, format_inner and cleanup panic slots.
  Its format reference selects 0x4304a5, the only one of 38 copies of
  the six-byte format template immediately following a NUL. The others
  occur inside longer literals.
* The MessagePack error destructor references the I/O error destructor
  at +0x1e in the Rust object. Only one of eight matching #115 destructors,
  0x3d580a0, calls the same I/O cleanup that both disjoint stores reach
  at 0x3d57fc0. That 209-byte function differs from the harness's
  173-byte version. The independently derived input bounds also choose
  0x3d580a0.

## Private input bounds and limits

The decoder references String Display, both error cleanups, the switches
and the Base64 constant by local, non-COMDAT section symbols in a single
object. The inference assumes that #115 retained these private definitions,
kept the input's ordinary text contiguous, preserved terminal unwind padding
and the relative order of the input's unmerged read-only sections. Different
symbol promotion, code folding, section sorting or constant merging could
invalidate these bounds.

The disjoint point read identifies the Rust personality CIE. Among 47,999
other records in that stream, 232 have at least four trailing CFA nops
after parsing instructions and operands. LLVM's four-byte record alignment
permits at most three ordinary nops. Final eight-byte section alignment
accounts for four more, so a longer run marks an input end. Missing extra
padding leaves the input boundary unknown. The [compiler control](builds.json)
checks this condition on every input FDE of each build.

A helper preceding a decoder cannot precede the earlier terminal frame
at 0x3b82620 in the decoder's CIE stream. A helper after a decoder can
have a different CIE and so the test allows one terminal frame at
0x3d66060 before excluding later copies beyond 0x3ddb620. The interval
can contain several input objects. Only 0x3d39fd0 of the 63 matching
String Display functions satisfies this necessary condition. Removing
either bound admits alternatives for both String Display and error drop.

Each compiler switch contains seven PC32 relocations to the owning
function. Their addends give an independent exact search for all seven
offsets in .rodata. Each has one match, at 0x7bc9b4, 0x7bc9d0 and
0x7bc9ec respectively. The 323-byte engine occupies its own non-mergeable
input section after the three switch sections. Only 0x7bd3aa of its two
copies follows the tables. The other at 0x5f405b belongs to a separate
archive engine path identified through the disjoint decoder. The three
LLD links verify the local references and order in the probes. Only
order is used, since their actual separations differ from #115.

The harness's deserialize callees originally measured 2,065, 5,848 and
1,428 bytes. The independently located #115 callees measure 2,066, 5,937
and 834. The jemalloc builds also differ. All six predictions concern
the callers and their actual address fields. No equivalence is claimed
for the original substitute account or bytecode types, the complete link,
the RocksDB runtime or Storage as a whole.

## Offline replay

Run from the repository root. The checked environment uses Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and the pinned ELF. For the optional
clean compiler replay, use Linux x86-64 rustc 1.95.0 with its LLD,
libclang 18, the original lockfile's cached dependencies and the checked
vendor tree.

```sh
P=research/work-items/RE-009-i3910-table35
(cd "$P" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$P/INPUTS.sha256"
python3 -B "$P/replay.py"

W=$(mktemp -d)
sh "$P/build.sh" "$W"
sh "$P/variants.sh" "$W"
python3 -B "$P/objects.py" "$W"
```

The [second clean build](repeat.log) reproduced all three compiler-object
digests in a different scratch directory and the repository's byte checker
accepted a private six-row subset with no masks. The compiler emitted
warnings in the vendor crates and an unused Result warning in the retained
probe. Neither the dependencies nor the probe source were changed.

The [local replay](local.log) and [Linux replay](linux.log) include the
two predictions, restored-byte digests and six unwind comparisons. The
controls reject a bit mutation at each of 2,350 byte positions, 89
mask-preserving field changes, six shifted starts, six truncations,
699 alternate placements and 12 role swaps. [records.json](records.json)
lists every field, earlier difference, surviving compiler candidate,
control and disjoint reference used in the comparisons.
