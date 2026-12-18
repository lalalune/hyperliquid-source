# RE-001 #3929 | Cancellation of the outbound consensus worker

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. Which stages of the network worker own the receiver,
client and queued payload, and which cleanup still runs after a panic?
See [raw comparisons and edges](records.json) and [replay](offline.log).

## Observations

Eight direct edges from five bodies reach [0x5a59630,0x5a597f3).
Four are in 0x5a8fd20. Both drop and [poll](../RE-001-node115-consensus-outbound-age-gates/)
at 0x5a7f6f0 read the state byte at +0x1e9. The latter has two
node/src/consensus/network.rs references and twelve edges to the same
eight selected helpers or slots. At 0x5a7ffff it writes the state and
on two unwind paths it writes 2. The drop reads a signed six-entry
table at 0x9393d0, guarding the range before indexing.

| State | Destination | Cleanup observed |
|---|---|---|
| 0 | 0x5a59658 | free initial string, drain receiver at +0x38 |
| 1, 2 or above 5 | 0x5a5972d | return |
| 3 | 0x5a596de | optional stream at +0x68, string at +0x100, drain at +0x60 |
| 4 | 0x5a5967d | cancel connect at +0x200, release payload at +0x180, then state 3 cleanup |
| 5 | 0x5a5968b | if +0xcf8 and +0xcf1 are both 3, cancel write at +0x250 and release buffer at +0x238, then release payload and follow state 3 cleanup |

The drain at 0x5aab270 was compared independently in
[bounded drain](../RE-001-node115-foundation-bounded-drain/).
The strong releases use 0x64e5b80 for the channel and 0x64e4cb8 for
the payload. The latter resolves to the registered 57-byte alloc
body at 0x5a8e7c0. It can free the buffer, then decrements the weak
count unless the pointer is -1, and can free 40 bytes. Both free
sites use 0x64df4a0. See also [deadline cleanup](../RE-012-node115-client-deadlines/).

## Independent probe and controls

[Source](sub.rs) models three suspension points. Its receiver contains
a shared handle. The stream, deadline and drain calls are opaque.
The live write owns the buffer through normal and unwinding cleanup.
The payload release has no landing pad at the normal call site. A
non-unwinding external boundary models this fact. This does not
establish a foreign ABI or the precise payload type.

| Start | Bytes | Raw equal | Fixed equal | Fields | LSDA |
|---|---:|---:|---:|---:|---:|
| 0x5a59630 | 451 | 381 | 363 | 22 | 68 |
| 0x5a505e0 | 100 | 90 | 84 | 4 | 12 |
| 0x5a3f4e0 | 80 | 65 | 60 | 5 | 28 |

Only four-byte PC32, PLT32 and GOTPCREL object fields with addend
-4 are excluded from fixed counts. Replay checks opcodes, symbols,
local sections, resolved fields, slots and every PC32 table addend.
The fixed FDE fields outside CIE, initial-PC and LSDA pointers agree,
as do the LSDA bytes. Among 51 worker-sized FDEs only this one
matches fixed bytes. Of 207 receiver-sized FDEs 58 match fixed bytes.
Both 0x57d82f0 and 0x5a3f4e0 match all five destinations. The worker
call at +403 and poll at 0x5a80231 select the latter.

* Every low-bit byte mutation in the three texts and table fails, as
  do extension, truncation, ten destination swaps and exchanged table
  entries for connect and write.
* Testing inner state 4 instead of 3 changes byte +106. Permitting
  unwind at the payload release changes the exception table and adds
  five bytes, with the first text change at +275. The locked Tokio
  receiver of (Arc of byte vector, Instant) produces a 369-byte task
  in this build. Its cleanup stays out of line.

## Inventory and gaps

Only 0x5a59630 changes from open to relocation-qualified in the
[reader review](../RE-001-node115-connection-reader-drops/). The client
remains a node-runtime registry control and receiver glue stays shared.
The frozen 10,075 intervals include 707 consensus bodies spanning
480,136 bytes, with 170 raw, 498 relocation-qualified, one unequal
extent and 38 untested. Full poll, exact types, joint helper build,
CIE and linked ELF remain open. No registry, final denominator or
identity change.

## Replay

Use Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and
rustc 1.95.0. Replay the reader review first from repository root
for the xref cache, locked deps and member lists. Static only.

```sh
set -eu
p=research/work-items/RE-001-node115-outbound-worker-drop
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/worker" "$d/deps"
    python3 -B "$p/compare_worker.py" "$d/worker" "$d/reader-drop/members.tsv" >"$d/worker/run.log"
    diff -u "$p/offline.log" "$d/worker/run.log"
done
for f in normal.o wrong.o may_unwind.o typed.o members.tsv; do
    cmp "work/counter-a/worker/$f" "work/counter-b/worker/$f"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the comparison command to regenerate records.json.
