# RE-009 #3910 · The shared default in the persisted code reader

**Both Storage references select the same `OnceLock<Bytecode>`.** The
second passes that cell to the cold adapter. The adapter supplies the
initializer through a separate table at `0x6487598`. The cell contains
a pointer to the initialized value and a state word. Its file image
contains no initializer pointer.

This uses only Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are link-time virtual addresses. No captured executable or
compiled probe ran. This joins the earlier [decoder](../RE-009-i3910-contract-decoder/),
[placed caller](../RE-009-i3910-journal-placement/), [two compiler
operands](../RE-009-i3910-journal-more/) and [previously unassigned
initializer caller](../RE-002-node115-revm-bytecode-default/). It adds
one candidate 40-byte Rust standard-library data object under Foundation.
It adds no code windows, Storage byte credit, indirect-site credit or
component gate.

## What selects each access

[paths.py](paths.py) checks all paths through the relevant caller edges
in the decoded FDE, including LSDA edges. The two field offsets in the
[Storage ledger](../RE-009-i3910-storage-integration/cells.tsv) point
three bytes into different instructions. Each instruction loads through
GOT `0x64e6c78`, whose RELATIVE addend is `0x64fdfc0`. The writable
16-byte image agrees with the linked Rust static. Its first eight bytes
are zero, the next four are 3, and its final four are zero.

| Instruction in `0x3916520` | Field | Condition and use |
| --- | --- | --- |
| `+0x7e` | `+0x81` | `0x31a0a10` succeeds in mode one and its output length is zero. R15 receives the cell address. |
| `+0x2ca` | `+0x2cd` | The state at `[r15+8]` was nonzero. RDI receives the same cell for `0x435059c`. |

An error at `+0x31` propagates. One byte takes the legacy arm at
`+0xd2` and two or more take the prefix test at `+0xc7`. Only the
empty arm reaches these two loads. The ready edge at `+0x8b` and the
normal return through `+0x2d6` are the only predecessors of `+0x91`.
The latter includes the race where the adapter's second state load
already sees zero. R15 still holds the original cell address.

At the join the decoder loads the Arc pointer and uses `lock inc` on
its first word. The following signed `jle` takes `ud2` for an old
unsigned count at least `2^63`. Incrementing `2^63−1` sets both SF and
OF and passes this particular test. Zero is excluded by the valid-live-Arc
assumption. After a successful increment, `+0xbc` releases the original
input and `+0x28a` writes the pointer at output +8 and tag 9 at +0.
If initialization unwinds, `+0x2ed` resumes the same input cleanup at
`+0x30b` before propagation. The [receiver proof](../RE-009-i3910-evm-receivers/)
binds both of these empty input calls to `0x6403fc0+32 → 0x161bce0`.
The earlier bounds and their valid-reader assumptions carry over.

## Two forced initializations

The [arguments force analysis](../RE-009-i3910-arguments-force/) describes
the shared futex function. Here both stack captures supply force one,
a reference to the capture in RDX and a table in RCX. After winning the
claim, `0x5c87d50+0xf4` uses **slot +32**. The build and the node have
the following paired targets. [records.json](records.json) includes
all nine method slots, compiler symbols and both sets of addresses.

| Adapter | State address | Table | +24 shim | +32 called closure |
| --- | --- | --- | --- | --- |
| `0x435059c` | `0x64fdfc8` | `0x6487598` | `0x43543a0` | `0x4350040` |
| `0x4350673` | outer frame `rsp+0xcc` | `0x6487688` | `0x43544e0` | `0x434fff0` |

The claim accepts low bits 3 (incomplete) or 2 (poisoned). The locked
exchange on success changes the word to 1 while preserving the waiter
bit 4. A competing thread can change 1 to 5, rechecks the value before
the wait, and retries on EINTR. Low bits zero return. The winner prepares
a zero completion word plus a prior-poison byte. Neither closure uses
the incoming OnceState argument. Each consumes its own stack option.
A missing capture leads to `once.rs` line 219, column 49.

On success, the exchange at `+0xfa` publishes 0. A propagating unwind
through the protected call goes to `+0x1ec` and exchanges 2 at `+0x1f4`.
Both paths test old bit 4 and can wake waiters. The verified outer
protocol model has seven states and ten changing edges. It permits a
fresh claim after poison. It rejects permanent poison and publication
before the payload write. Its abstraction collapses waits and failed
claims. It assumes only this compatible writer protocol, ordinary ABI
and aliasing, valid Rust objects, and no asynchronous mutation outside
the protocol. The model does not identify who first initialized the
process-wide cell or prove all other writers, scheduling or liveness.

## Construction and cleanup

The 547-byte outer closure zeroes the captured option word and retains
the destination in RBX. It prepares the static STOP and the 32 bytes
at `0x4585a0`. The initially private hash cell has state 3. The inner
capture points to a present byte followed by those 32 bytes and to the
destination at `rsp+0xac`. The setting closure consumes the byte and
copies two 16-byte lanes. On the ordinary private-cell path, publication
sets the state to zero before the outer closure copies the result.
These operations support the field interpretation in [the vendored
Bytecode source](../../../src/node115-db/vendor/revm-bytecode-41.0.0/src/bytecode/mod.rs)
and [JumpTable](../../../src/node115-db/vendor/revm-bytecode-41.0.0/src/legacy/jump_map.rs).

| Allocation offset | Checked value on success |
| --- | --- |
| `0x00..0x10` | Strong and weak counts 1, 1 |
| `0x10..0x30` | Empty jump table words 0, 1, 0, 0 |
| `0x30..0x50` | Static Bytes table `0x6485430`, pointer `0x4376fd` to STOP, length 1, owner 0 |
| `0x50..0x58` | Original length zero |
| `0x58..0x78` | KECCAK_EMPTY |
| `0x78..0x7d` | Completed hash state and legacy kind, both zero |
| `0x7d..0x80` | Copied trailing padding, values unspecified |

The 128-byte allocation uses `0x6355830`, independently identified as
`_rjem_malloc` by the [jemalloc link](../RE-002-node115-jemalloc-source-link/).
Eight 16-byte copies precede the only successful pointer store at
`0x4350040+0x171`. The static Bytes drop through `0x6485430+32`
reaches a distinct one-byte return at `0x43bdfc0`. All five slots are
RELATIVE, making this table ineligible for a standalone data row.

* A nested initialization unwind enters `+0x1ba`. Local states 0, 2 and
  3 reach the static Bytes cleanup at `+0x1e2`. The other state path
  reaches the invalid-state diagnostic.
* Allocation failure requests alignment 8, size 128. Its [OOM dispatch](../RE-002-node115-std-oom-source/)
  depends on the hook cell `0x64fffb8` with fallback `0x5c9ad9a`.
  A returning hook reaches the abort path. If the failure propagates an
  unwind, `+0x208` calls `0x4357b90` on the prepared stack value. This
  drops the static Bytes, skips the zero-capacity deallocation and
  accepts the completed local hash.
* The outer callback has cleanup-failure landings at `+0x202` and
  `+0x21d`. The input cleanup has its own at `0x3916520+0x310`.
  These exception edges are conditional. No observed panic, actual
  hook selection or successful unwind is claimed.

## Independent table placement and limits

[compiler.py](compiler.py) uses the unmodified two-codegen-unit probe
from RE-002. [compiler.bin](compiler.bin) is its complete ThinLTO
`uses` CGU 0 ELF object. [link.json](link.json) records the functions,
frames, data and selected loader entries from the separately linked
probe, SHA-256 `e6482a03b677bddc362dfe74d4c4c5c0c989a01625d9f3f0866b8bc522612f50`.
The link's two default calls reach the same initializer. Its 547-byte
object section and all 16 relocations reproduce the prior probe.

`predict` takes the object, node text and FDE ranges. It cannot read
the node table or loader addends. The previously placed direct call
selects one of seven compatible adapters. Its table LEA gives the VA.
Compiler section 31, file offset 1664, supplies the entire 40-byte image.
The first three words are 0, 8 and 8. Its last two words carry
`R_X86_64_64` relocations to a thunk and closure.

1. Of 47 FDEs of length 547, only `0x4350040` agrees outside the 16
   compiler displacements.
2. Of 68 FDEs of length 18, 13 agree outside their one displacement.
   Only `0x43543a0` calls that selected closure.
3. Comparing afterwards gives 40 raw-equal file bytes, 24 direct bytes
   and two independently predicted RELATIVE addends. The nested table
   is already registered. [Overlap checks](overlap.log) cover both
   code and data registry indexes before the proposed addition.

All 17 selected FDEs agree in call-frame program, CIE, personality,
LSDA and type records. Of 1,985 linked code bytes, 1,739 agree raw and
all 1,725 outside 65 external four-byte RIP and branch fields agree.
Local branches remain compared. Fourteen outer references agree at
the checked destination level. The probe uses an allocator shim at
`+0x115`. Both `+0x218` PLT destinations import `_Unwind_Resume`.
The allocator and external unwind bodies remain outside this comparison.
There is no claim of matching all descendants or of a complete node link.

## Replay

Use the repository root, Python 3.12, Capstone 5.0.7 and the pinned
artifact. The [build](build.log) ran offline on existing Boat 08 with
one low-priority CPU. The [offline replay](offline.log) includes the
existing receiver checks. [Input hashes](INPUTS.sha256) pin prior
evidence, sources and readers. [NOTICES](NOTICES) covers compiler output.

```sh
p=research/work-items/RE-009-i3910-default34
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B -O "$p/verify.py"
python3 -B research/work-items/RE-009-i3910-evm-receivers/verify.py --integration
```

With the existing locked Linux crate cache and rustc 1.95.0, the extra
check rebuilds only this case and compares the captured native records.
Use a fresh scratch directory. Run the overlap check on pre-addition
revisions. An integrated tree should report its own new row.

```sh
bash "$p/build.sh" work/default34-check
python3 -B "$p/verify.py" --build work/default34-check --addition work/default34-delta.json
python3 -B "$p/overlap.py" c4c4c53dbee14f16fe06557657e5647381be3b02 9b63e6fc673af519fb1bd40d849020df16def16e
```
