# RE-011 #3922 · Block and transaction receipt handlers

**Component** EVM RPC. **Target** Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. These are two first-party receipt handler polls. The request wrappers and
callees retain their own coverage. This packet changes no completion gate.

## Evidence

- **Change types** — non-ui.
- **Proof of change** — Before this change a single receipt was selected by its request hash alone.
  A stale locator or alias could return the wrong receipt or null. The handler now reads a block
  at the saved transaction height and uses its transaction and receipt at the saved index.
  The two Rust tests below fail on the base with just the tests changed. Both pass after the fix.
- **Test results** — 133 Rust tests passed on Boat Linux x86-64 with the receipt patch over
  `bb9af5df7aa73a1126e0c1ca92c15815b25f9170`. Two independent Rust object builds agreed.
  Four Python tests passed, including 30 interpreted cases and four code mutations.
- **Runtime logs** — [Offline output and source hashes](offline.log),
  [compiler comparisons and raw differences](records.json), [block image](../RE-011-node115-evm-rpc-identity-batch-16/bodies.bin),
  [transaction image](../RE-011-node115-evm-rpc-identity-batch-17/bodies.bin),
  [target-derived vectors](vectors.jsonl). The logs identify the tested receipt files before
  any concurrent changes. No captured executable was run.

[Integration log](integration.log) covers the updated code on
`e10d0b93297546a78de53f4675311a8e9db5cca0`. The two receipt tests and
one block bloom test fail with that revision's handler. The changed
library passes 190 tests on Boat Linux x86-64. The node passes 43
HTTP unit tests and the selected block, call and RPC integration suites
(4, 23 and 19 passes respectively, with the block test run in two suites).
These runs include the [shared height](../RE-011-i3922-shared-tip/) and
[block bloom](../RE-011-i3922-block-logs-bloom/) cases.

## Observations

The two request poll functions use RIP-relative LEAs to install vtables.
Each table gives a 512-byte, 8-aligned future with its poll in slot +24.
All addresses below are ELF virtual addresses. Function ends are exclusive.

| Method | Request poll | LEA | Vtable | Handler FDE |
| --- | --- | --- | --- | --- |
| eth_getBlockReceipts | 0x2d0d290 | 0x2d0d7ce | 0x6445638 | 0x2a238e0..0x2a2487f |
| eth_getTransactionReceipt | 0x2d09990 | 0x2d09c8a | 0x64456e0 | 0x2a26d40..0x2a28300 |

At 0x2a2712c the single-receipt poll calls 0x2698760 with the request hash.
An absent position returns none without reading a block. On success it polls
0x2a191e0 at 0x2a27285 before either positional bounds check. The index is
read at 0x2a275f8. Transaction stride is 336 bytes. The call at 0x2a279c1
collects rows of 40 bytes. The conditional move at 0x2a279db and optional clone
at 0x2a279e7 select the corresponding row. If either entry is absent, the
poll returns none. The hash call at 0x2a27a69 reads the selected envelope.
The load at 0x2a27a85 takes the height from the saved position. At 0x2a27cf5
the poll calls the assembler via GOT slot 0x64e2248, bound to 0x171f7e0.

The block poll obtains the latest height before resolving the selector.
With the internal optional selector absent, latest, safe or finalized,
the interpreter observes a read of the latest height. Earliest uses zero,
an explicit number uses its value and a block hash uses the height index.
Pending and a missing hash return none without a read. This covers decoded
handler inputs only. At 0x2a24126 the block poll takes the height from the
**header**. The collection call at 0x2a24349 sends paired envelopes and rows
to [the fallible projection](../RE-011-i3922-receipt-projection/). Output ends
with the shorter input. An assembler error at index one suppresses the third
call and propagates the error. An empty zip returns an empty list.

[trace.py](trace.py) uses the repository's static Python x86 interpreter
with nine extent checks. It interprets the two polls, 0x2a0bf50, 0x2316480,
0x231d650, 0x22da790, 0x2784a20, 0x231c200 and 0x294cfc0. It supplies
synthetic store acquisition, lookups, latest height, archive responses,
error conversion, assembly, allocation, memcpy, empty log cloning and
destructor boundaries. Assembly records the incoming metadata and uses
distinct output markers. Query bytes 0x34 differ from envelope bytes
0x10 through 0x12. Archive height 73 differs from header height 99.
Each assembler call sees the selected row and the complete row slice.
When the reader first returns pending, both handlers retain the acquired
store and resume the same read. Reader failures reach conversion with
discriminant 39 even at an invalid transaction index.

Changing the interpreted index source or row comparison removes the
second transaction. Switching the height load to the index or timestamp
changes metadata without changing the result tag. Each mutant is checked
for its specific effect in interpreter memory. The ELF stays unchanged.

## Independent compilation

| Poll | Raw equal | Relocations | Equal outside fields | LSDA bytes | Call sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| Block | 3,744 / 3,999 | 64 | 3,743 / 3,743 | 217 | 35 |
| Transaction | 5,134 / 5,568 | 109 | 5,132 / 5,132 | 357 | 59 |

[check.py](check.py) requires one complete compiler STT_FUNC per FDE.
It retains all raw differences. It masks exactly 173 non-overlapping
zero-filled four-byte compiler fields, 21 PC32, 74 PLT32 and 78 GOTPCREL.
It checks a one-to-one binding for 48 compiler names and ELF bases,
including direct callee starts, GOT destinations and the dynamic memcpy
binding. Reapplying those bindings reconstructs all 9,567 text bytes.
The two unplaced bodies have 8,878 equal bytes and zero raw-equal bodies.

The data comparison resolves 26 switch entries across six subtables,
seven file/line/column records and two 128-bit constants. Each source
location has an absolute pointer relocation and its path bytes are checked.
The unwind comparison uses [unwind_compare_115.py](../../../tools/unwind_compare_115.py)
to omit placement addresses, blank the CIE personality pointer and FDE
LSDA pointer, then compare personality, CIE, range, CFA program, LSDA,
types, sites and filters. The verifier rejects 15 changes to body extent,
opcode, relocation set, call identity, jump destination, source location,
landing pad and constant. Treating pending as latest yields 3,892 bytes.
Incrementing the transaction index preserves 5,568 bytes but changes
78 bytes outside relocation fields.

[build.py](build.py) uses the [server macro lock](../RE-011-i3922-evm-rpc-server-macro/Cargo.lock)
for Alloy consensus and RPC types 2.1.1, primitives 1.6.1, jsonrpsee-types
0.26.2 and related dependencies. It compiles the external [API](api.rs)
as an rlib, then [receipt.rs](receipt.rs) and the two
[Rust](evm_rpc/src/evm_rpc.rs) [handlers](evm_rpc/src/evm_store.rs) with
two codegen units, optimization, overflow checks and ThinLTO.
Source location directives add whitespace to temporary Rust inputs.
The build retains unlinked compiler objects and never includes node bytes.

## Inferences and remaining limits

The external Rust types and private layouts are witnesses. The arrangement
of tables, IP option, unused fields, error variants and drop roots explains
the generated code without recovering the original source. Unused block
field witnesses adapt the MIT [store projections](../RE-011-i3922-store-projections/)
model. Opaque callees and compiler root functions receive no match credit.
The interpreted cases use cached hashes and empty logs. Real assembly
and log handling have [separate evidence](../RE-011-i3922-receipt-logs/).

The in-memory backend uses its transaction table for the position and
maps each block transaction hash to a receipt, preserving the existing
handling of sparse rows. A missing row in the middle of a sparse map has
no direct representation in the dense native vectors. The simulated store
cannot establish live database, networking, or whole-node equivalence.

## Reproduce

From repository root with a populated locked Cargo cache, Linux x86-64,
rustc 1.95.0 (59807616e), LLVM 22.1.2 and Python 3.12.3. Use a dedicated
target directory so each dependency has one release rlib.

```sh
set -eu
p=research/work-items/RE-011-i3922-receipt-handlers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
python3 -B "$p/trace.py"
python3 -B tests/test_i3922_receipt_handlers_115.py -v
RAYON_NUM_THREADS=2 python3 -B "$p/check.py" --rebuild
cargo +1.95.0 test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
```

Identity batches 16 and 17 already register both functions. This replay checks the
independent compilation against the same 9,567 unplaced bytes, with no additional
window credit. Source offsets in records.json refer to the two images in that order.
Use `--rebuild --write` to regenerate the comparison records.
Use `trace.py --write` to regenerate vectors after the interpreter checks.
To reproduce the failing base in an isolated copy, use the two changed
tests with the original `src/evm-rpc/src/handlers.rs` at the revision above
and the focused cargo command in the offline log. The failing tests are
`position_and_both_rows_must_exist` and
`block_receipts_take_the_block_locator_and_position`.
