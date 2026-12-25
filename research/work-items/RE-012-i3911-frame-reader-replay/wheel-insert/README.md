# RE-012 #3911 transport | Where does a fresh frame deadline go?

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on cbef65de042b082300cfba06aa778e6b9347ac98. Only this directory changes.

## Evidence

The poll-install fixture supplied a synthetic singleton at 0x5ceae3e.
Here the same jump destination 0x5cea7c0 and its call at 0x5cea8d0 to
0x5cf6880 are interpreted from the pinned ELF. See run.log for complete
objdump bytes of both FDEs, their hashes and direct edge checks. Addresses
are ELF VAs. Only fresh, unlocked, active drivers with six empty levels,
null waker and finite requested ticks are exercised. Nothing runs the node.

At 0x5cf689f an unsigned tick at or below the wheel time returns tag 1
and the link pointer. The caller clears link+56 (seeded with 7 to detect
the store), resets the deadline to MAX and leaves the key at the requested
tick. For future ticks the highest differing bit selects a six-bit group
capped at level five. The shift uses the level word at +1024. The slot
gets two identical endpoints and +1032 gains its bit. The helper returns
tag zero and the tick. At 0x5cea972 the caller decrements driver+120
before comparing. Interpreting this word as a wake hint, zero or a later
hint requests 0x5ce09a0 under lock. Equal nonzero hints suppress it.
The call is recorded and stubbed. No scheduler effect is inferred.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/wheel-insert
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Two independent builds of standalone model.rs agree on output. Tools
and options are in run.log and run.sh. All 588 rows match the byte
interpreter, including power boundaries through bit 63, both observed
frame ticks and elapsed inputs. Repeated inputs count as rows. Fields
are now, tick, hint, key, deadline, waker state, status byte, flat slot
(-1 empty), six masks and signal count. The replay checks endpoints,
links, overflow list and unlock. In-memory XOR to OR, unsigned below to
below-or-equal and elapsed equality mutations each diverged.

No Cargo changes, compiled identity, masks, registration or gate claimed.
Rescheduling, shutdown, panic and contention remain open. Next connect
the reader polls to these writes and observe cancellation on the same wheel.
