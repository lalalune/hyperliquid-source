# RE-001 #3906 foundation-34 | unsigned millisecond caller

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2973fb5647009ec74c3ae5219c0a7535e87a8f9d`. The catalogue already
lists node115-ovf-vendor-1628f50 for the date constructor. No window
covered 0x3d4f490. This is a new caller candidate for coordinator review.

## Observations

The verifier parses three actual .eh_frame entries and disassembles
each entire interval. It walks both caller and error helper CFGs with
calls assumed to return. The 60-instruction caller at [0x3d4f490,0x3d4f57f)
keeps RDI as destination, saves RSI and compares it unsigned against
185480451503999999. At 0x3d4f505 the RIP slot 0x64dfff0 has a unique
RELATIVE relocation to 0x1628f50. EDI receives a quotient plus 719163.
A zero EAX at 0x3d4f50b joins the above-limit edge at 0x3d4f561.

The direct call at 0x3d4f569 passes stack scratch and the address of
saved RSI to 0x1567a50. Its only normal return follows stores of RAX at
+8 and dword 1 at +0. Thus the caller's jne at 0x3d4f572 cannot take
the alternate success path on normal return. Error writes tag 0x89 and
the opaque qword at +8, preserving bytes 2..7. Success writes tag 0x1a2,
date at +4 and two words at +8/+12, preserving bytes 2..3. RAX returns
the destination pointer. See offline.txt for bytes and branch targets.

## Interpretation and limits

For each logged multiplier m, divisor d, shift k and numerator n, the
verifier checks 0 <= (m*d - 2^k)*n < 2^k up to the relevant bound.
The excess is below 1/d, so flooring yields exact division. Including
the initial shifts gives divisors 1000, 86400 and 86400000. The low
32-bit subtraction is exact modulo 2^32 since the remainder is below
1000. These observations support milliseconds since Unix epoch,
seconds of day and nanoseconds. The outer limit admits CE days through
i32::MAX. The packed year limit rejects much earlier, starting at
8210266876800000 ms. The positive-day oracle uses the actual correction
and flag tables and checked-add/year gates from the RE-014 constructor.
It is a static arithmetic model, not execution of captured code.

The dependency-free no_std lib.rs uses binary search instead of those
tables. Its tests node115.rs and target_vectors.rs check anchors and
signed edges. New MIT src/millis.rs builds separately against this rlib.
A trial edit of lib.rs failed make verify because prior manifests pin
it. The edit was removed and the original hashes preserved. Cargo alone
does not include the new unit. The probe checks both destination fills
and error callback arguments. Its XOR token stands in for the opaque
helper result. Formatting, allocation, panic paths, type identities,
pointer ABI, codegen identity and integration remain open. No masks,
coverage registration, component gate or whole-node equivalence claim.

## Evidence

Change types: non-ui

Test results: On the base above with this change, make doctor and make
verify passed. Three Cargo tests passed. Replay from repository root
using pyelftools 0.32 and Capstone 5.0.7.

```sh
P=research/work-items/RE-001-node115-part-foundation-34-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path src/node115-daycount-date/Cargo.toml --target-dir work/f34-build
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py" > work/f34-replay
cmp "$P/offline.txt" work/f34-replay
```

Proof of change: 155295 distinct inputs include a full Gregorian cycle
at one point per day, all final 1000 millisecond positions, range samples
and both rejection thresholds. Two fills yielded 310590 comparisons,
zero mismatches. Flipping the actual relocation addend low bit failed
the slot check. Compiling a corrupted nanosecond scale yielded 302200
mismatches beginning at 999 ms.

Runtime logs: offline.txt records the verifier output. Each edge prints
16 destination bytes followed by one callback indicator byte.
