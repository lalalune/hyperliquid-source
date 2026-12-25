# RE-012 #3911 transport | Who releases the pending RPC read waker?

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 9db3ecb8aeb997a60d0e196669550811521923cf. Only this packet changes.

## Observations

exchange-cancel stopped at tag 2. Here the parent offline x86 interpreter
polls 0x5ab4390 to Pending before substituting a synthetic timer entry for
that tag. The header and compressed body destructors take frame +0x50 and
+0x88. Their calls at ELF VAs 0x5a47170 and 0x5a46340 pass frame +0x168
and +0x180 respectively. The two full FDE hashes in replay.log match
catalogue node115-listen-bind-5a52490 and node115-tokio-scheduler-5ceafd0
without masks. The call at 0x5a5249c resolves through 0x64dfe40 to the latter.

For tags 0 and 1 the driver offsets are +0x240 and +0x160. A singleton
pending list (+0x20 all ones, +0x28 equal to 42) loses both endpoints.
At 0x5ceb0bb the entry result byte clears, +0x28 becomes all ones and
the atomic word at +0x40 receives bit 1. Old zero takes the waker,
clears its table and resets the word before calling slot +24 under lock.
Old one leaves word 3 and the table for the wrapper's tail dispatch
after unlock and reference decrement. An already finished +0x28 skips
the transition entirely. Busy state is a branch probe only.

24/24 combinations passed. Columns are body, tag, deadline, initial word,
waker present, patch and result. Result contains callbacks (lock byte,
reference decrements since suspension), total decrements, lock, head, tail,
deadline, word and result byte. Three in-memory controls redirect the
table clear (double callback), change OR mask (5 instead of 3) and
redirect the tail clear (stale tail). An earlier nonzero table immediate
control halted on unmapped address 0x19, replaced by the observable
double callback control.

## Replay from root

Python and binutils versions in static.log. No captured execution.

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/registered-drop
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/static.sh" | diff - "$q/static.log"
python3 -B "$q/replay.py" | diff - "$q/replay.log"
```

Parent clock, socket and timer poll hooks remain synthetic. High reference
counts, a recording callback and uncontended lock exclude last-owner,
concurrency and unwind claims. No new Rust build, registration or gate.
Next check non-sentinel wheel unlink and occupancy at level boundaries.
