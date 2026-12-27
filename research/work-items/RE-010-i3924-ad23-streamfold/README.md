# RE-010 #3924 · Recording action stream fold

Can the recording stream caller reproduce the additional recorder call,
reply ownership and unwind paths visible in Linux x86-64 node #115?
The [Rust fold](main.rs) compiles to **1,574/1,574 bytes after placement**.
The [shard](../../byte-windows/action-dispatch-ad23-streamfold.json) includes
one new first-party action-dispatch window. The denominator here is one
complete caller. Counts are zero raw-equal bodies, one relocation-qualified
body and zero unmatched bodies. No component gate changes.

The only input ELF is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source and reference base is
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The
[owner inventory](../RE-010-node115-action-dispatch-function-inventory/inventory.tsv)
at `9a2a6afe921c4a56ff61f620fda1fd5f4cac156f` still placed this function
in set M. Its two siblings already had windows. The new Rust adapts the
MIT [stream caller](../RE-010-node115-stream-action-caller/README.md) and
the [recording wrapper](../RE-010-node115-callers-and-handler-twins-wave3/README.md).
The ownership classes follow the
[executed rows](../RE-009-node115-abci-executed-rows/README.md) and the
[reply converter](../RE-010-node115-action-error-replies/README.md).
All changes are local to this packet and its single shard.

## Observations

Addresses are linked ELF virtual addresses. The FDE at `0x1384a50` covers
`0x5866cb0..0x58672d6`, file offset `0x5865cb0`. Capstone decodes 313
instructions and 24 calls. Every internal branch lands at an instruction
boundary. The compiler STT_FUNC, section and FDE cover the same 1,574 bytes.
Of 135,313 target FDEs, three have this length. Only this FDE matches the
compiler text outside its actual relocation fields.

| Stream | Adapter call | Fold | Frame | Router | Usage map |
| --- | --- | --- | --- | --- | --- |
| Central | `0x231c058` | `0x27048a0` | `0x3f8` | `0x2bda7c0` | `+0x968` |
| Timed | `0x5b30ff5` | `0x5863ab0` | `0x3f8` | `0x54a3a00` | `+0x968` |
| Recording | `0x5b2f355` | `0x5866cb0` | `0x4f8` | `0x54a2f90` | `+0x14d8` |

The verifier rebuilds the original 1,455-byte Rust sibling and places it
against both prior windows. Each matches with 19 relocations and equal
unwind metadata. Recording adds a separate saved reply across a potentially
unwinding recorder call, uses the shifted usage map, and copies a full row
before advancing the iterator. The offsets below are relative to `0x5866cb0`.

- At `+0x137..+0x16c` the fold copies a 328-byte row, advances the cursor
  by 328 and moves the 240-byte action from row offset 16. The output guard
  contains the length pointer, count, base and exchange pointer. The call
  at `0x5b2f355` starts with count zero. The fold can also append to an
  existing prefix. Output slots are 360 bytes.
- The deadline check at `+0x188..+0x247` skips expiry for a zero marker
  or a deadline greater than or equal to the clamped block milliseconds.
  On expiry the weight saturates on multiplication by four and again on
  addition. The selected entry receives the 12-byte clock at value offset
  48. `+0x4cb` stores error `0xd0`. A router returning that error reaches
  conversion directly without running the expiry charge.
- Context byte 1 selects the router call at `+0x32a`. The alternate arm
  saves the saturating count at exchange offset `0x50`, sets byte `0x78`,
  calls the same router at `+0x37e` and clears that byte on return.
  At `+0x3a7`, slot `0x64ebc68` resolves to `0x51fcd30`. Arguments are
  exchange + `0x7c0`, user pointer, saved count, pointer to the 32 bytes
  following the context tag and action pointer. Both success and returned
  failure go through this call. The recorder therefore gets the count
  saved before the router, even if the router changes exchange state.
- Both branches test reply tag 15. Errors go through `0x4e4c690` and
  `0x5951270`. Success goes through slot `0x64e6420` to `0x36aec00`.
  Both converters receive row byte `0x124`. After conversion the optional
  sequence starts at one or saturating-increments. The output retains the
  user, metadata and all 33 context bytes. The length is committed before
  iterator cleanup on normal and exceptional exits.

## Compiler comparison and closure

[records.json](records.json) contains input digests, object and target
unwind bytes, all raw byte differences, addresses, instruction anchors,
external call witnesses, callee extents, dynamic slots, table entries and
negative results. [rebuilt.hex](rebuilt.hex) is the unplaced compiler text.
Two builds in independent directories agree. The fold has **1,496/1,574
raw bytes equal** and **1,478/1,478 equal outside relocation operands**.
Each of 13 PLT32 and 11 GOTPCREL fields is four bytes with addend -4.
The verifier predicts all 15 distinct destinations from other FDEs
before comparing this fold and applies the signed PC-relative displacement.
It checks repeated symbols in both directions. No other byte changes.
Three register calls use the imported memcpy address loaded by the fold.
The checks include the memcpy GLOB_DAT, _Unwind_Resume PLT jump and
JUMP_SLOT, local RELATIVE slots, all 92 recording router table destinations
and their wrapper calls, and all 15 success jump-table destinations.

CIE `0x103d604` and CFA bytes agree after resolving link-time pointers.
The personality resolves to `rust_eh_personality` at `0x5cad7b0`.
The exception table at `0x3d46e8` matches all 84 bytes, including three
alignment bytes. Its 12 ranges assign recorder unwind to `+0x5bd`
(drop the owned reply), error formatting to `+0x5d5` (drop the error),
and router unwind to `+0x5ed` (drop the action). These paths converge on
length writeback and iterator cleanup. The panic-on-cleanup calls at
`+0x5cf` and `+0x5e7` are in gaps between LSDA ranges.

Three existing helpers match the same compiler build with equal unwind
records. Their bytes receive no new credit.

| Callee | Raw | Placed | Additional check |
| --- | --- | --- | --- |
| Result drop `0x5620aa0` | 14/19 | 19/19 | Tag 15 routes to error drop `0x5630000`, other tags to `0x56374e0` |
| Remaining rows `0x59d02b0` | 174/194 | 194/194 | Both action cleanup calls and allocator slots |
| Table probe `0x4eff000` | 284/316 | 316/316 | Four panic locations checked by source suffix, line and column |

## Fixtures and controls

[traces.py](traces.py) feeds authenticated instruction bytes to the
repository's Python decoder with detached synthetic memory. The 109
[traces](traces.tsv) cover 64,575 interpreted steps, 621 instruction
addresses in six FDEs, including 288 in this fold. Hash, probe, entry
and insertion use their decoded instructions with spare table capacity.
Hooks supply memcpy, weight, the router, recorder, converters and drops.
These traces cover the empty and multi-row cases, prefix preservation,
context tags 0, 1, 2 and 255, flag bytes, expiry equality, pre-epoch
clamping, millisecond boundaries, saturation, repeated users, and a
router that overwrites the dispatch count. The final field is the event
sequence. The preceding fields are the 15 inputs from `trace`, then
sequence, dispatch count, active byte, usage and timestamp equality.
A dash denotes absence or an empty event sequence.

[fixtures.rs](fixtures.rs) compares the Rust fold against all 109 traces
and separately injects panics in five paths to check prefix ownership,
drop order, length and state. Only the independently built test binary
runs. The static decoder does not cover native unwinding. The verifier
changes each of 1,574 target bytes in turn, redirects all 24 destinations,
alters 120 RELA attributes and corrupts 181 unwind bytes and the personality.
All changes are detected. Five source controls also fail.

| Alternative | Bytes | Failure |
| --- | --- | --- |
| Error code `0xd1` | 1,574 | One non-relocation byte at `+0x4d3` |
| Nested tag 2 | 1,574 | One non-relocation byte at `+0x30f` |
| Expire at equality | 1,557 | Extent |
| Extend via map | 1,574 | Frame `0x648`, 597 non-relocation differences |
| Forward the original result unchanged | 1,685 | Frame `0x508`, extent |

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, rustc and Cargo 1.95.0, and the dependencies from the sibling
[Cargo.lock](../RE-010-node115-stream-action-caller/harness/Cargo.lock)
already cached, run the following offline checks.

```sh
p=research/work-items/RE-010-i3924-ad23-streamfold
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds the locked sibling harness with one job. It passes
the resulting indexmap 2.10.0 and tikv-jemallocator 0.6.0 rlibs and their
dependency search path as `$DEPS` in the [offline log](offline.log).
The isolated Linux run used `--staged-shard`, which checks the same shard
under `work/streamfold/`. The normal command checks the submitted shard.
The saved names preserve LLVM suffixes. Replay tolerates differences
only in the numeric suffix of compiler symbol names. The warnings are
from opaque fields of the original sibling probe.

## Inferences and limits

Names and Rust source organization are inferred. The explicit fold and
length guard model the observed closure. The surrounding vector owner,
payload definitions, callback signatures, and recorded context semantics
are partial models. The recorder and success converter are external
boundaries. Rust router and description wrappers are six-byte adapters.
The local hash, default entry, action drop and error drop differ in extent
from their targets (388/363, 160/164, 378/4,241 and 387/815 bytes,
respectively). No transitive helper, full data layout, vtable, linked
node, native runtime or whole-ELF identity claim follows. The next
question is whether the recorder at `0x51fcd30` can reproduce its
buffered and immediate paths with the same 32-byte argument.

## Evidence

- Change types: non-ui
- Test results: [Linux rebuild and tests](offline.log) passed both tests, all placements and corruption controls.
- Proof of change: [Compiler bytes](rebuilt.hex), [comparison](records.json) and [single-window shard](../../byte-windows/action-dispatch-ad23-streamfold.json).
- Runtime logs: [Static comparisons and synthetic Rust tests](offline.log). No captured executable was launched.
