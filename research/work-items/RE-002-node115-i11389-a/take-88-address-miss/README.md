# RE-002 #11389 · What follows an address group miss?

Foundation / info-api / fees. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 83aa55cb8c8f77e1bf9e179d3bb17e533f811991. Static linked ELF VAs.

## Evidence

The [volume packet](../../RE-004-node115-referral-total/README.md)
left the 999999 comparison open. In [0x2f10640,0x2f10aa7) both
the [ring search](../take-88-address-ring/README.md) miss at
0x2f1076b and the tree exhaustion branch at 0x2f10742 land at
0x2f107e5. The code passes state+176 and the key to IndexMap lookup
at 0x2f107f2. A non-null pointer goes directly into the volume
call at 0x2f107ff via RELATIVE slot 0x64e8bb8.

| Condition | First result word | Write at +8 |
|---|---|---|
| Null lookup | 1 << 63 | 10000.0 |
| Unsigned total below 1000000 | 1 << 63 | (1000000 - total) / 100.0 |
| Otherwise | (1 << 63) + 1 | No write here |

The unsigned branch precedes subtraction. The positive difference
always fits signed conversion. The divisor at 0x459498 and immediate
at 0x2f1085b match the two compiler constants. The miss arms jump
to the common return at 0x2f10a13 without constructing the row vector.
Short and Reached are inferred names. Units and public meaning unknown.

## Implementation and comparison

Independent miss.rs uses the existing MIT fee model as a separate
rlib. Two builds follow the caller's actual total_volume symbol into
that object. Putting the module in the same crate instead yields 423
bytes. Recheck the prior IndexMap object bytes from the builder packet.
Apply S+A-P only at the recorded fields with GOT slots where applicable.
No masks. Every field omission and single-byte flip fails.

| ELF VA | Comparison | Raw | Placed |
|---|---|---:|---:|
| 0x2eeae10 | Existing IndexMap FDE, ten fields | 771/810 | 810/810 |
| 0x3c1ec40 | Fresh total FDE, three fields | 417/429 | 429/429 |
| 0x2f107ff | Probe +25, call and compare | 8/12 | 12/12 |
| 0x2f10876 | Probe +54, subtraction through division | 17/21 | 21/21 |

These last two spans are instruction comparisons within a larger
function. The complete 94-byte probe has different registers, branches
and return handling. No whole caller match. The tests exercise null,
empty, fractional, threshold, high-bit and saturating totals through
both ledger variants. Only rebuilt test code runs. The existing model
uses a returning overflow hook and a stand-in tree iterator boundary.

## Reproduce

Run at repository root on Linux x86-64 using Python 3.12, Capstone
5.0.7, binutils 2.42 and rustc 1.95.0. offline.log retains object
hashes, compiler options, disassembly, raw comparisons and controls.

    make fde-index
    p=research/work-items/RE-002-node115-i11389-a/take-88-address-miss
    python3 "$p/trace.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Results and limitations

No new registration or gate. Link the two existing records through
this caller. No original enum, unwind identity or full dependency
closure inferred. Next compare the successful lookup path's buffer
clone and the retained count before and after Take.
