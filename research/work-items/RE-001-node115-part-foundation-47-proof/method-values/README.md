# RE-001 #3906 Foundation · Method discriminants and extension bytes

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 440ee96ffbb1aede7507657cac83669ffecafd4c.
The seven-byte caller previously stopped at Method. Independent MIT Rust
method_value in src/node115-three-digit-decimal/lib.rs now returns the
logical inner variant and preserves accepted extension spelling. It uses
the existing no_std crate and unchanged lockfile.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, binutils 2.42,
Python 3.12.3 and pyelftools 0.33 run

    p=research/work-items/RE-001-node115-part-foundation-47-proof/method-values
    bash "$p/replay.sh"
    bash "$p/../text-values/replay.sh"
    python3 "$p/../verify.py"

Only authored Rust runs. Temporary builds and table extraction use work/.
Cargo timing varies.

## Observations

offline.txt records the three FDEs, selected caller instructions, complete
parser and short helper disassembly, RELATIVE record and both tables.
All addresses are ELF VAs. The method arm calls through 0x64e24c8 at
0x1798821. Its addend is 0x2e4fe40. Byte 11 branches to the existing
invalid-value path at 0x179869d. Otherwise the caller moves 24 bytes and
stores outer tag 3 at +64.

Length zero maps via 0x618914 to 0x2e50138 (11). For lengths 3 through 7
the immediate comparisons spell GET/PUT, HEAD/POST, PATCH/TRACE, DELETE
and CONNECT/OPTIONS. Their stores in that order yield 1/3, 5/2, 8/6, 4
and 7/0. These are case sensitive. Nonempty misses below 15 call
0x2e54570. Its unrolled lookups use 0x61a00c and reject zero entries.
Success takes 0x2e500ae and stores 9. At length 15 and above the branch
at 0x2e4ff2f goes through allocation before the table loop at 0x2e50010.
A zero entry leads through cleanup to 11. Otherwise each mapped byte is
copied and the parser stores 10 with pointer and length. Every nonzero
entry equals its index. In particular '#' is rejected while '!' survives.

## Evidence

- Change types: non-ui
- Proof of change: The harness reads nine discriminants from immediate
  stores and all 256 lookup entries directly from the authenticated ELF.
  Standard spellings and the threshold are manual instruction readings.
  It varies each byte through all values at every position of each
  standard name and extension lengths 1 through 16 and 64, plus empty.
- Runtime logs: offline.txt retains both build results and compiled
  corruption witnesses for admitting '#' and making length 15 inline.
- Test results: Four crate tests passed. Both debug and optimized probes
  passed 62465 cases each. Both mutants failed on the intended boundary.

## Limits

Borrowed results model normal returns assuming successful allocation.
No allocator, deallocation, panic, padding or object lifetime equivalence.
The public variant names are inferred. No compiled body comparison, masks,
registration or gate claimed. Next trace the method comparison arm at
0x1798b37 to check extension equality against these representations.
