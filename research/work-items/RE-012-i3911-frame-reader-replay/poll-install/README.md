# RE-012 #3911 transport | Does a pending frame retain its timer across polls?

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at f8b23fce2bfd2afebe92d9b4643d7c8aca68579e. Only this packet changes.

## Scope and observations

Earlier registered-drop supplied the entire entry after suspension.
Here both reader FDEs from ../deadline-race run through the timer poll,
with the original scripted socket and clock. See run.log for ELF VAs,
FDE hashes, slot targets, full wrapper, poll and old-entry destructor,
and the uncontended waker path. See ../install-tick for conversion and
../registered-drop for RPC cancellation. No captured program runs.

The parent decoder lacks lock xadd at 0x5cf2dde. poll.py checks those
five bytes and implements only this instruction locally with the
interpreter's add flags and a single-threaded exchange. The old entry
has tag 2. Its destructor returns before cancellation. Initialization
sets the new handle, clears links and waker state, and installs an
all-ones deadline before calling conversion. The fixture checks these
fields at the jump to 0x5cea7c0. There it supplies a synthetic singleton
with key MAX and the observed finite deadline, as in registered-drop.
This models the insertion outcome only. No wheel selection is assumed.

The synthetic origin is 1000 s plus 1 ns. The observed header deadline
1040.002 s yields tick 40002 at future +360. The compressed body
deadline 1020.005 s yields 20005 at +384. Each new poll reaches
0x5ce91b0 and clones with state 1. Replacement releases the previous
payload after state returns to zero. RPC nested drop after poll three
releases the surviving payload and clears both list endpoints.

## Comparison and limits

model.rs uses an optional saved payload and one retain per registration.
The handle stub supplies a borrowed counter initialized at 2^32 without
simulating lookup increments. Body cases already dropped the header,
so start one lower. Only relative changes have ownership meaning.
Callbacks supply synthetic vtable results. Pending budget checks concern
the final packed TLS bytes only.

16 scripts, 48 Pending results, 8 RPC cancellations and 176/176 event
matches. Prefix columns are reader, body flag, handle tag and constrained
flag. Retain reports prior count, insert offset and tick, clone/drop
payload and state, pending packed budget, payload, state and count,
cancel count, deadline and endpoints. Three interpreter mutations alter
retain amount, released payload and release presence. Redirecting the
empty-slot branch to the adjacent normal exit initially preserved all
events. The retained unconditional branch skips both replacements' drops.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/poll-install
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Two standalone Rust builds reproduced the same comparison with versions
in run.log. No dependency changes, machine-code comparison, masks, new
registration or gate. Contention, unwind, listener cancellation and
actual insertion remain open. Next trace 0x5cea7c0 on an empty wheel.
