# RE-008 · #3926 · Last settings owner at 0x5a8cdb0

Which fields does the first startup handle release when its last strong
reference goes away, including an unwind between its two observers?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worker a, MIT. Initial base `08e782023b18634e8586235b0457bd5b641c9e5c`.
Shared checkout during replay `ef454c50bbe6b43fa98e6cfd9f8f56bbe962335c`.
The replay takes the allocator source from the initial base and uses no
live registry or current revision check.

All twelve small drops in the issue have registrations. In particular
[server Links](../RE-008-node115-server-links/) covers 0x2a93f30 and its
twin, and harness-rematch-06 covers 0x2cdb850. Previous i3926-a/b and
pair-a/b packets address admission, permit handoff, quorum and mempool
frames. The [startup drops](../RE-008-node115-consensus-startup-future-drop-bytes/)
left their first Arc payload opaque. [Batch 20](../RE-008-node115-consensus-identity-batch-20/)
bound the watcher release only by role and address. The intervening
[owner inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
lists 0x5a8cdb0 as a lead with three consensus callers and 31 others.
The local check in [validation.log](validation.log) found no overlap across
131,628 live rows. No online PR lookup or submission.

## Replay

From the repository root, with local rustc 1.95.0, GNU ar, Git, Python
3.10+, Capstone and pyelftools, run

```sh
set -eu
p=research/work-items/RE-008-node115-i3926-step2-a
w=work/i3926-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
for f in body.bin candidate.json records.json; do cmp "$p/$f" "$w/$f"; done
```

[verify.py](verify.py) pins one CPU and builds two clean serial copies
with direct rustc, edition 2021, O3, checked overflow, PIE, one codegen
unit for base and up, four for watch. The compiler inputs are [watch.rs](watch.rs),
[up.rs](up.rs) and the pinned tikv-jemallocator 0.6.0 entry-point model
from RE-001-node115-foundation-drop-layouts/probe/base.rs. The logger
grouping adapts that packet's A97i layout. No Cargo resolution or native
allocator link. Only [cases.rs](cases.rs) in a separate Rust test build
with the system allocator executes. The captured ELF is read as data.
Scratch output goes under work/i3926-step2-a.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) contains full unlinked
and captured bodies, source, archive and object hashes, all RELAs, raw
differences, endpoints, unwind records and negative builds. [body.bin](body.bin)
is the untouched compiler section of the sole proposed [candidate](candidate.json).
All addresses are original ELF VAs, ends exclusive. The verifier checks
the header index, each FDE's PC and extent and the whole compiler STT_FUNC.

* 0x2ac2c4d and 0x2ca670d in the 201-byte future drops at 0x2ac2bf0 and
  0x2ca66b0 pass +0x18 after the last strong decrement. The override
  watcher at 0x5a794a0 passes +0xd0 at 0x5a796fb. Each call uses
  0x64e7250 whose RELATIVE addend is 0x5a8cdb0.
* Offsets below are from the allocation. At +0x6d0 a capacity word of
  2^63 selects the tree at +0x6d8. Otherwise nonzero capacity frees
  40 bytes per slot. Next come a byte buffer at +0x20, registration
  at +0x140 via 0x64e1088, and two calls to 0x5a39fb0 on +0x168
  and +0x410. The lock offset agrees with the watcher's 38-word prefix
  after accounting for the 16-byte Arc header.
* The optional logger at +0x38 is absent for a nanosecond word of
  1,000,000,000 at +0x138. When present, the table at +0xf0 drops
  before the writer at +0x40. Unwinding earlier fields instead calls
  0x5a5b1e0, which repeats that test and tail-jumps to the same writer.
  Both exits release the implicit weak reference at +8 with the dangling
  check, and free 0x708 bytes only on the last weak decrement.

| Whole function | Raw equal | Equal outside RELAs | Placed | Credit |
|---|---:|---:|---:|---|
| 0x5a8cdb0..0x5a8cf3b | 337/395 | 327/327 | 395/395 | new rust-alloc candidate |
| 0x5a5b1e0..0x5a5b241 | 90/97 | 89/89 | 97/97 | existing control |
| 0x5245460..0x52457ad | 821/845 | 821/821 | 845/845 | existing control |

Zero raw-equal, three relocation-qualified, zero unmatched in this
three-body comparison. Only the actual 25 four-byte RELA fields are
excluded in the middle column. Placement uses S + A − P with A = −4
and captured addresses for PLT32, GOTPCREL and PC32. Both nested symbols
are selected by the parent's own RELAs. The tree Location matches
navigate.rs line 600 column 48 including the path via 0x64a36e8.
The parent has a fully placed 60-byte frame at 0x13aafe8 and 52 raw
exception bytes at 0x3eb128. The logger frame matches. The tree's 16
exception bytes match but its 112-byte frame has four extra trailing
nops versus 108. The complete unequal records are retained.

Test results: Two builds agreed including the archives. The replay
also passed with Python -O. Nine observer and writer event sequences
derived from normal calls and LSDA pads drive 180 synthetic Rust cases
per build. These cover two map arms, 0/1/11/12/127 entries, optional
logging, cloned ownership, retained weak handles and single panics.
The static event walk takes the empty-table shortcut and projects only
the four callbacks. It does not simulate allocation or a panic runtime.

Runtime logs: [validation.log](validation.log) includes compiler and
comparator output. Switching the first observer's pad from +0x137 to
+0x132 skips event 3. Moving the logger declaration preserves offsets
and size but changes the first fixed byte at +0x60 and produces 4123
instead of 1234. A second 40-byte layout preserves the entire unlinked
parent yet grows the tree drop from 845 to 849. No aligned credit for
that extent. All 1,337 single low-bit flips, six length changes and
a redirect bypassing the optional logger fail placed comparison.

## Limits

Field meanings, map key/value types, callback implementations and original
build flags remain inferred. Registration, observer and writer are opaque
unwinding callbacks in the model. Their full target bodies, native allocator,
unwind runtime, concurrent behavior and full node identity remain open.
The candidate uses consensus as research allocation only. No first-party
credit, registration, shared source change or gate request. Repository-wide
checks are coordinated separately. Next test whether the actual observer
layout from RE-001-node115-foundation-lock-observers can replace both
opaque releases in the same build.
