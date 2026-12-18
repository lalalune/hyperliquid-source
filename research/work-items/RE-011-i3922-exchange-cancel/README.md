# RE-011 · #3922 · Cancelling the write-forwarder HTTP exchange

Slice A, Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new first-party FDE at **0x174f420..0x174f7a8**. The parent
destructor at 0x174dad0 calls this function for the exchange at +0x40.
The forwarder poll calls it at 0x174a995 and 0x174bce8.

## Static observations

The state byte at +0xa0 selects three cleanup paths. Other states return.

| State | Cleanup |
| --- | --- |
| 0 | Release the optional maps at +0 and +0x20, the method at +0x58 between them, then the owned buffer at +0x40. |
| 3 | Tail-call the first request destructor at 0x174f8e0 on +0xa8. |
| 4 | Inspect the timed body reader at +0xd8, release two owned buffers at +0xc0 and +0xa8, then drop the response at +0x290. |

In state 4, the reader state at +0x28a is +0x1b2 relative to the reader,
as in RE-011-i3922-send-raw-cancel. Reader state 3 calls 0x174d8d0 on
+0x178 and clears +0x289, including on unwind. Reader state 0 checks
the inner state at +0x113 and releases the vector or initial Bytes as
needed. The poll also calls 0x174d8d0, 0x174f8e0 and 0x174f040.

The two BTreeMap IntoIter::dying_next specializations have similar names.
The one called at 0x174f5d6 reads the node length at +0x16a.
The one called at 0x174f664 and 0x174f6bf uses +0x1c2, and the caller
releases each owned value at +0xb8 with stride 24. The verifier locates
each symbol's own compiler section and checks the corresponding
16-bit length load against its actual target. Interchanging the bindings
fails even with identical relocation masks.

## Rebuild and results

Run from the root with rustc 1.95.0, Python 3.11+, pyelftools 0.33,
Capstone 5.0.7 and the locked crates cached.

```sh
p=research/work-items/RE-011-i3922-exchange-cancel
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=4 python3 -B "$p/verify.py" --rebuild
```

The offline build uses the RE-011-i3922-forwarder-response-drops harness
lockfile for hyper 0.14.16, tokio 1.53.1 and tikv-jemallocator 0.6.0.
The model uses edition 2021, -O, overflow checks, 16 codegen units,
ThinLTO and saved objects. The verifier reads the unlinked destructor
section without placing operands. Neither node nor harness is executed.

823 of 904 bytes agree raw and all 820 bytes outside 21 four-byte
compiler relocation fields agree. Ten distinct symbols map one-to-one
to ten destinations. The destructor has no literal or jump-table references.
All ten LSDA call ranges and landing pads agree at 0x19d174. See
records.json for the raw differences, destinations and masks, and
offline.log for two replays. Omitting map iteration produces 773 bytes.
Moving the loops into the async function produces 922 bytes and moves
its state byte to +0xe0. Opcode, extent and iterator controls also fail.

## Inferences and limits

The borrowed and owned maps, method, label strings and response are
layout hypotheses. The first request is an opaque 600-byte future with
a potentially unwinding destructor. Its poll, the request construction,
the two maps' meanings and the forwarder logic remain unresolved.
The two iterator bodies here are 958 bytes each versus 938 in #115.
Only their node layouts and call bindings are used. Helper bodies, the
indirect Bytes release, exception actions and CFI are outside this claim.
No gate changes. New code is MIT.
