# RE-002 #11390 · String Display adapter and Cursor short writes

Foundation, rust-core and rust-std. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1ca0b996a42c276b22b73a498dd0a25dd84d2863. ELF VAs throughout.

## Evidence

Change types: non-ui

Test results: Two matching offline runs with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7, GNU ar 2.42 and pyelftools 0.33.
Run from root

    set -o pipefail
    d=research/work-items/RE-002-node115-i11390-a/cursor-string
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records both object paths, target and frame
bytes, displacements, rejected controls and decoded instructions.
Cursor-decimal replays transitively. No new compilation or captured
execution. The session's make verify passed on the initial checkout.
Catalogue check reported stale research/catalogue/components.json.

Proof of change: panic-cursor found a register mismatch at 0x5ca7380.
The existing upper-twin record identifies a matching source. This replay
compares the original Rust ThinLTO output from RE-009-node115-db-shard-guards
(records.json row 10, rebuilt.hex decoded offset 4197, overflow checks on)
and explains the mismatch using the published MIT OR Apache-2.0 sysroot.

## Implementation and comparison

Libstd section 1945 passes (ptr,len,formatter) to core section 932.
That 18-byte wrapper passes (formatter,ptr,len) to Formatter::pad.
Tracing the MOV operands in the single ThinLTO body gives exactly the
second tuple. The first stage alone differs at offsets 2,5,8 even
when given the final GOT slot. None of 68 indexed 18-byte FDE starts
matches the separate wrapper placed against this slot. This supports
inlining without establishing the original build flags or unique origin.

| FDE range | Raw / placed code | Frame VA | Raw / placed frame |
|---|---:|---|---:|
| 0x15ebba0..0x15ebbb3 | 15 / 19 | 0xcbc9f8 | 14 / 20 |
| 0x5ca7380..0x5ca7393 | 16 / 19 | 0xfe2dcc | 13 / 20 |

Both GOTPCREL fields at +15 use 0x64df720 minus next PC, reaching
0x167fa70. Section 1945 supplies compatible unwind metadata only.
Place CIE distance and initial PC, no masks. Swapped placements and
individual byte flips fail.

## Results and limitations

The outer arguments 0 and 3 and nested argument 0 share this adapter.
Default flags clear 0x18000000. The jump at 0x167fa8f selects the
+24 tail through 0x167fdff with unchanged pointer and length. Cursor
at 0x5ca5a90 copies min(request, capacity minus clamped position).
BOUND columns give initial position, request, copied, final position
and error flag. These are static projections of unsigned comparisons.

After the first nine literal bytes, 503 bytes fit exactly. The next
three-byte literal then fails. A 504-byte argument already fails
during the argument, after copying 503. The stored error at 0x64c39a8
leads through the error return and drop to the +72 retry. These sizes
are boundary controls, with no claim about actual thread names.
No external memcpy, runtime or gate credit. Both text windows already
exist. Next check how the retry's Vec writer handles reserve and copy.
