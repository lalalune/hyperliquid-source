# RE-010 #3924 · Liquidate arm 10 handler

Linux x86-64 node #115 is pinned to SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet extends the [admission reconstruction](../RE-010-i3924-ad23-liquidate/README.md)
and the [plan transposition](../RE-010-i3924-ad23-liquidate-plan/README.md).
The [action entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
and [function inventory](../RE-010-node115-action-dispatch-function-inventory/inventory.tsv)
locate the three bodies. All intervals use an exclusive end.

| Route | #115 FDE | Unplaced raw equal | Equal outside relocations | LSDA spans | Interpreter starts |
|---|---|---:|---:|---:|---:|
| Central | `0x262aa00..0x262bb67` | 4,277/4,455 | 4,271/4,271 | 21 | 756/868 |

The central body has one FDE of its length in #115. Rust's function
symbol, compiled FDE and original range agree. The CIE, personality, CFA
program with padding and full exception table match. The
[byte-window shard](../../byte-windows/action-dispatch-ad23-liquidate-handlers.json)
uses the unplaced Rust object from [central.hex](central.hex). Only the
compiler's 46 four-byte fields receive relocation treatment.

## Reproduction

On Linux x86-64 with the pinned artifact in `artifacts/node/115/hl-node`,
run from repository root. The verifier needs the admission packet,
repository tools, rustup with Rust 1.95.0, Python 3.12, Capstone and
pyelftools. See [offline.log](offline.log) for exact versions and results.

```sh
p=research/work-items/RE-010-i3924-ad23-liquidate-handlers
python3 -B "$p/verify.py" >work/liquidate-handlers-check.log
cmp work/liquidate-handlers-check.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) checks reference data and the shard byte for byte.
Use `--write` only for intentional regeneration. The verifier checks the
ELF machine, artifact size and digest before reading instructions. The
only executable built and run is the independent Rust test program.

[build.py](build.py) runs two clean compilations in separate directories.
It requires agreement on the whole selected object hash, body, field list,
data items and unwind. Exact commands with temporary path remapping are in
[records.json](records.json) under `compiler.central.command`. The core
compilation uses the following options in a folder with the Rust sources.

```sh
rustup run 1.95.0 rustc --edition=2021 --target=x86_64-unknown-linux-gnu \
  -Copt-level=3 -Coverflow-checks=yes --crate-type=rlib resolver.rs
rustup run 1.95.0 rustc --edition=2021 --target=x86_64-unknown-linux-gnu \
  -Copt-level=3 -Ccodegen-units=8 -Coverflow-checks=yes \
  -Cllvm-args=-phi-node-folding-threshold=0 --crate-type=bin --emit=obj \
  -Clto=thin --extern resolver=libresolver.rlib --cfg central handler.rs
```

## Observations and inferred source

* In the central route, direct calls from wrapper `0x2c18c40` at
  `0x2c18f68` and router `0x2bdbaa0` at `0x2bdc530` enter
  `0x262aa00`. The verifier also decodes the corresponding index-10
  signed switch displacements on all routes. RDI points to the reply,
  RSI to the 72-byte action projection, RDX to a caller address and
  RCX to exchange state. The request comes first, followed by 20-byte
  account and default addresses at offsets 32 and 52.
* [handler.rs](handler.rs) checks the default before examining the request.
  The central copy inlines both checks. The first inlines its membership
  searches, the second calls `0x243c970` and `0x2d9a810`. Both can call
  `0x2c6e7e0` to follow owners. [admission.rs](admission.rs) models
  terminating chains over sorted trees or circular deques.
* An isolated asset goes through `0x46aac00`. A spot result takes the
  `0x174` path. A normalized perpetual with the DEX marker set produces
  `0x65` with its normalized id. The same rules apply inside each
  explicit cross group. The outer row count and each asset count may
  reach 10,000. A larger count exits with `0x158`. An explicit address
  is checked after processing its assets, including when its set is empty.
* The fresh normalized groups enter `0x3ddbe40` through GOT slot
  `0x64e5fb8`. The isolated and omitted-cross forms pass an empty map.
  On success the handler passes the account, zero flag, optional isolated
  id and prepared plan to `0x2c300a0`. It wraps three returned words in
  response tag 3 or propagates an error with outer tag 15.
* The [clearinghouse accessor](l1/src/dex_registry/clearinghouses.rs)
  follows the MIT [ChildVault reconstruction](../RE-010-i3924-ad23-childvault/README.md).
  An eager missing-DEX error value explains the destructor on a valid
  lookup. The captured panic location independently identifies this path
  and line 11, column 29. The allocator projection is reused from that
  packet via the sibling plan. Those symbols are unresolved in the
  compiler probe. Tests use the system allocator.

The source is an independent projection. Its type names, opaque storage,
ownership alternatives for out-of-line destruction, optimizer settings and
helper boundaries are inferred. The classifier in [resolver.rs](resolver.rs)
covers the synthetic market domain only. The explicit trade probe preserves
a may-unwind boundary and has no order engine. The extra set consumer keeps
the common iterator cleanup reachable.

## Evidence and controls

[operands.py](operands.py) gives the independent operand census and
[proof.py](proof.py) checks every corresponding instruction. The central
body has 24 PLT32 calls, 15 GOTPCREL calls and seven PC32 data references.
All fields are zero in the compiler object with addend -4. A displacement
computed from the recorded symbol placement and relocation site produces
the complete target body. The verifier compares the panic string, file
paths, line and column data, vtable layout and method roles. It checks the
RELATIVE slots, `memcmp` GLOB_DAT, `_Unwind_Resume` PLT and JUMP_SLOT,
and FDE boundaries for direct callees. The shard retains the original
compiler bytes. This is a relocation-qualified comparison without a
linked-image claim.

All 35,640 single-bit changes, three swapped references, truncation and
independent CIE, CFA and LSDA changes fail verification. Moving the vault
borrow before the loop leaves 66 fixed differences with equal unwind.
Using 16 codegen units reproduces the fixed code but adds four trailing
DW_CFA_nop bytes. Both alternatives retain raw compiler outputs.

[differential.py](differential.py) reuses the bounded
[static interpreter harness](../RE-010-i3924-ad23-liquidate/oracle.py).
It re-derives 339 pinned inputs and adds 15 new layouts. All 1,062 static
trials traverse the actual #115 handlers. The harness interprets the
classifier, normalization and plan, tracks allocations and checks that
the inputs stay unchanged. Imports and allocator calls use synthetic
memory, and trade uses scripted success or rejection. [replay.rs](replay.rs)
compares all 354 typed outcomes, asset calls, admissions, owner walks,
normalized groups and downstream arguments against those traces. Sixteen
interpreted changes and four source mutations are rejected.

The extra cases isolate a word copied at reply offset 24. A second or
third oversized set copies the previous set's address in all three
input representations. A grouped spot after id 5 copies 5, including
when the previous successful asset was in the preceding group. The word
on a first spot varies by build. The projection uses `MaybeUninit` for
these words and never reads them as defined error payloads. The
interpreter records their values separately from the typed reply.

The records preserve callee size, identity, raw code and comparison gaps
where compiler definitions exist. For example the central owner walk in
this ThinLTO context is 812 bytes against 797, and the local `next_tree`
forwarder is five bytes against 538. Separate earlier work establishes the
walk and plan profiles. These handlers do not certify all helper bodies,
the error formatting implementation, trade, settlement, panic execution,
whole-ELF layout or a component milestone.

The integrated registration records byte offset zero explicitly for the
standalone `central.hex` excerpt. The registry checks this coordinate
on each operand record alongside its extent and source digest. The
initial log before adding the coordinate is retained in
[pre-registration.log](pre-registration.log).
