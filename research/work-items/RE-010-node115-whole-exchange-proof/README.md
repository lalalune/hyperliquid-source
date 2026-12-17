# RE-010 #3919 · Exchange reset-index vote wrappers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Packet only. MIT.

## Evidence

Change types: non-ui

Proof of change: Three previously uncompared exchange FDEs now have an independent Rust
object comparison, including all nine indirect calls. Coordinator candidates are
`[0x2761c40,0x2761cce)`, `[0x5490540,0x54905ce)`, `[0x54905d0,0x549065e)`.
Each unplaced object comparison differs in 12 bytes. Each placed comparison matches
142/142 bytes, 426 total, zero masks. No registry or gate changes.

Test results: Boat Linux AMD64, make doctor and make verify passed on the base.
Doctor reports analysis ready and exact rebuild unavailable. Replay from repository
root with the node and work/index/node-115-fde.tsv present.

```sh
set -eo pipefail
P=research/work-items/RE-010-node115-whole-exchange-proof
python3 "$P/verify.py" | diff -u "$P/offline.log" -
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the static run of
`python3 research/work-items/RE-010-node115-whole-exchange-proof/verify.py`.
The verifier redirects the first prepare call to the valid commit slot and independently
changes the first caller's success comparison from 17 to 16 in memory after digest
verification. Both are rejected. No target execution.

## Attribution and comparison

The mapped inventory lists the wrappers and vote handlers as source citations and
both helper FDEs as bracketed. Independent binary checks here decode their eight
actual .eh_frame records using indexed offsets. Each handler contains two direct
calls to its respective wrapper. Both consume AL against 17 and converge on the
same success and error destinations within that handler. See the logged addresses.
The wrapper branches around both the copy and commit on tag 2, returning the byte
at +8. Otherwise it passes the tag, that byte and 191 opaque bytes to commit.
The tail uses MaybeUninit to avoid assuming all fields are initialized.

The names and token/side interpretation follow
[the SetBole operation evidence](../RE-010-node115-set-bole-reset-index/README.md)
and src/exchange/src/set_bole.rs. That evidence supplies the prepare and commit
entry points independently of placement. The Rust structs model the observed
interface only. They do not recover original types or prove both call sites
originate in the same source variant.

The verifier compiles reset.rs with rustc +1.95.0 --crate-type=lib --emit=obj
-Copt-level=3 -Cpanic=abort. It locates unique .got slots via .rela.dyn RELATIVE
addends for both helper addresses and GLOB_DAT for memcpy. For each object
R_X86_64_GOTPCREL field it writes slot minus (field VA + 4) before comparing
the complete body. Target instruction bytes supply no placement operands.
The unplaced mismatch counts are retained in the log.

## Scope limits

At the base, joining inventory.tsv start_va/end_va to node115 start/end in
research/catalogue/byte-coverage.json gives 418 exchange and seven sibling
matches (three assets, two staking, one risk, one action-dispatch) among 792
mapped candidates. 367 lack exact windows. Of 458 exchange windows, 40 fall
outside that snapshot. None of the eight FDEs above overlaps a catalogue window.
The three new comparisons are pending registration. Bracketing alone cannot
assign the residuals. The mapped E8 survey also misses the indirect calls
resolved here. Neither set defines a module denominator.

The two helper bodies (1,785 and 284 bytes), three vote handlers (45,860,
44,573 and 44,573 bytes), transitive calls, state layout and runtime memcpy
implementation remain outside this comparison. No claim of complete exchange
identity, linked node equivalence or original compiler provenance.
