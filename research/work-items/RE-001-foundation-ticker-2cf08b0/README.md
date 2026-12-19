# RE-001 #3906 · The periodic stream at 0x2cf08b0 and cancellation at 0x2decdf0

Foundation allocation. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 99ca2fd252. Static analysis only. Two dependency comparisons,
no first-party or gate credit.

## Evidence

The four calls at 0x2cdcce3, 0x2cdcdd9, 0x2ce0e84 and 0x2ce0f04
in the two selects at 0x2cdca20 and 0x2ce0de0 reach the same poll.
All addresses are ELF VAs. [The seed analysis](../RE-008-lu-unfold-state-115/README.md)
records the 232-byte allocation and two builders that supply 10.0 and
a zero initial tag. Here the question is whether the five resume paths
and both cancellation paths can be reproduced together.

| Range (exclusive end) | FDE | LSDA / bytes | Raw | Outside fields | Fields |
|---|---|---|---|---|---|
| 0x2cf08b0..0x2cf0b3a | 0x119911c | 0x27881c / 104 | 544/650 | 534/534 | 29 |
| 0x2decdf0..0x2decef6 | 0x11ac7d8 | 0x284d3c / 52 | 225/262 | 222/222 | 10 |

The compiled symbols are futures-util 0.3.31 Unfold::poll_next and
core::ptr::drop_in_place for UnfoldState with Option<f64> seed.
On the seed path, the code at 0x2cf08ca reads the tag and payload
at +8 and +16, writes outer tag 2 and copies the interval, flag
and opaque word from +0xd0, +0xe0 and +0xd8. At 0x2cf08fe it
drops the old state. Outer tag 1 selects the future. The five signed
offsets at 0x60fa24 agree with the object jump table.

| Byte at +0x31 | Landing | Interpretation |
|---|---|---|
| 0 | 0x2cf0959 | Select the delay |
| 1 | 0x2cf0a80 | Panic after completion |
| 2 | 0x2cf0a73 | Panic after an earlier panic |
| 3 | 0x2cf097f | Resume the inner timer |
| 4 | 0x2cf09c0 | Resume the wait with zero bypass |

XOR 1 indexes the adjacent f64 words at +0x10 and +0x18. For a valid
Option tag, Some selects its payload, None selects the interval.
The timer call at 0x2cf0986 goes directly to 0x2d4f8b0 when the flag
is set. The call at 0x2cf09c7 goes to 0x2d4f790 otherwise. Pending
returns 2. On success 0x2cf0a39 stores 1 to the future state, calls
the destructor and clears the outer and seed tags before returning
1. This supports a one-time optional delay followed by a fixed
interval. A fresh override is not produced by the success path.

The destructor checks outer tag 1, then branches on the same 3 and 4.
The direct path checks +0xb0 against 3. The nested path checks both
+0xc8 and +0xc0 against 3. They select scheduler releases by bytes
+0x40 and +0x50 respectively and call the same timer cleanup at
0x2dfec10. Both the poll and drop bind the same two Arc slow-path
symbols to slots 0x64dfdc8 and 0x64dfdb8 and the same destinations.

## Reproduce

From the repository root on Linux x86-64. The script uses the existing
locked foundation-blocking, foundation-occurrences and foundation-worker
inputs. Cache missing crates with cargo +1.95.0 fetch --locked on
the respective manifests before the offline build. The replay used
rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU binutils 2.42.

```sh
p=research/work-items/RE-001-foundation-ticker-2cf08b0
for i in A B; do
    bash "$p/build.sh" "$PWD/work/i66/build$i"
done
python3 "$p/replay_ticker.py" work/i66/build{A,B}/ticker
bash "$p/alternatives.sh" "$PWD/work/i66/buildB"
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2cf08b0 --stop-address=0x2cf0b3a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2decdf0 --stop-address=0x2decef6 artifacts/node/115/hl-node
```

Use --write on replay_ticker.py to regenerate bodies.bin and census.json.
The initial A and B probes reused separate dependency builds from the
shell comparison plus the locked futures-util build via --cached.
The executable is never invoked. Only the saved objects are compared.

## Implementation and comparison

driver.rs uses the scheduled module from src/node115-base with
tokio::time::sleep. It retains the opaque word and chosen delay
across the await. Their application purpose remains unknown.
The transparent pin projections keep the two timer polls out of line.
Without either boundary, the exploratory eight-unit build with
import limit 20 produced 820 bytes, including a second switch table.
The matching configuration uses both boundaries with ThinLTO, eight
codegen units, overflow checks, PIE, optimization level 3 and the
same import limit.

The competing model that passes the original delay to the next tick
produces 794 bytes. Inverting the flag produces 654. alternatives.log
pins the two complete poll hashes. Neither is truncated or registered.

Two normalized-only matches, zero raw-equal bodies. Across 912 bytes
769 agree raw and 756/756 outside the four-byte PC32, PLT32 and
GOTPCREL fields, all with addend -4. The raw objects' function
bytes and every difference offset are in bodies.bin and census.json.
offline.log records both comparisons. The verifier checks all five
jump destinations at instruction boundaries, the 63-byte panic
message, unfold.rs:108:21, the distinct lu.rs:386:64 and probe
driver.rs:30:51 locations, relative GOT slots and direct destinations.
Both LSDAs agree exactly. CIE 0x103d604 and FDE comparisons exclude
the personality, CIE reference, initial PC and LSDA reference fields.
Each byte is corrupted individually. The verifier also rejects
truncation, extension, shifted starts, exchanged resume states,
redirected timer polls, swapped release targets and a wrong Arc slot.

## Limits and next question

The inner poll boundary adds a five-byte direct tail jump to
timer_wait. The target calls the inner poll directly. Retaining explicit
pointers to both timer polls added another five-byte tail jump on the
outer edge. Retaining just the stream poll removes that extra jump.
The resulting outer wait matches 213/213 outside fields and the two
unwind releases match 102/102 and 90/90. They receive no new credit.
The inner poll measures 772 against 784 and the optional timer
destructor 210 against 136 in this build. The independent timer
packets cover other partitions. This comparison does not close
transitive calls, debug paths, absolute placement or runtime behavior.
Next, determine which partition keeps the 136-byte destructor while
preserving both poll boundaries without the forwarding jumps.
