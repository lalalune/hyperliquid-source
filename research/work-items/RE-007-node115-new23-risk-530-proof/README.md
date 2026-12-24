# RE-007 #3916 · #115 rank scan dispatcher and exception edges

Tested base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db, Linux x86-64.
Only this packet changes. MIT. Node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result for the coordinator

The unregistered dispatcher [0x3d9e0b0,0x3d9e389) has a **56/56 byte
identical compiler exception table** at 0x30a9f4, including alignment,
with five decoded call edges. The FDE at 0x1268bec matches in all 136
bytes outside its three four-byte references (CIE, start and LSDA).
The linked CIE is 0x103d604. The object uses PC32 references to the
specific text and exception table sections. No CIE or personality identity
claim. Consider the table for unwind evidence only. Do not register the
729-byte text as relocation-qualified. Of 671 raw equal bytes, six are
inside the 15 four-byte relocations. 665/669 other bytes agree.
The helper windows below already have owners. No new gate or coverage credit.

## Observations

The seed list is empty. The FDE TSV and the actual .eh_frame lookup agree.
The prior risk-rank-scan packet left par_extend at 713 bytes with 14 units.
Using the existing rank-collect callers.py with 0x3914de0 0x3ebe180
0x3d9e0b0 0x3c6dc40 0x44dcd90 found one direct caller of this dispatcher.
The registered foundation collector at 0x3c6dc40 initializes [0,8,0]
at rsp+0x50 and calls it at 0x3c6dc80. Its bridge call at 0x3d9e145
is one of five references to 0x3ebe180. The latter calls 0x3914de0 at
0x3ebe1f9. Those two Rayon windows and rank 0x446b840 are already catalogued.

At 12 units the four unequal nonrelocation bytes are offsets 85,90,144,146.
The two LEAs at 0x3d9e101/106 bind rsp+16 and rsp+88 to r10 and r11 in
opposite order. The pushes at 0x3d9e13f/141 reverse register selection
too. Both push the original rsp+88 then rsp+16 before pushing r15.
Replay checks the straight-line interval, internal branch targets, temporary
uses and stack arguments. No register masking or binary edits. This proves
the argument values only. The 12-unit build does not reproduce the registered
618-byte bridge (prior packet reports 586). Other exploratory 8,13,15,16
unit builds gave 713-byte dispatchers. A wider sweep timed out.

The checked sum at 0x3d9e182 uses an overflow Location with matching
accum.rs suffix and 204:1, with different path prefixes. The whole-list
reserve at 0x3d9e32e and overflow call share landing 0x3d9e36e. In contrast
the per-chunk reserve at 0x3d9e2bb lands at 0x3d9e338, which restores
the remaining list and conditionally frees the current allocation (capacity
times 56) before list drop. Both drop calls lead to 0x3d9e383 on a second
unwind. The two object symbols referenced twice each reproduce the complete
reserve and drop FDE text outside relocations (130/142 and 153/157 raw).
The log records symbol, offset, ELF type (2 PC32, 4 PLT32, 9 GOTPCREL),
addend and decoded target for each text field, plus actual GOT destinations.
Only memcpy has its dynamic name checked. Other target names are inferred
from compiler symbols and peer bodies. No full link placement claim.

## Rust interpretation and tests

The monomorphization ties the paths to Rayon's Vec ParallelExtend for
IndexMap account FilterMap in scan::ranked_all. This is the unknown-length
list-of-vectors branch of rayon 1.10.0 iter/extend.rs. It reserves for the
sum then appends chunks with a second capacity check. The test uses the
real scan, rows dependency, position-rank modules and locked Cargo libraries.
Two Rayon workers process 128 descending keys with 32 expected rows per
side and an empty missing-asset scan. Isolated positions avoid the cross
summary stand-in. Tier and maintenance dependencies are harness stand-ins.
This tests ordering, filtering and row contents, without establishing
production margin arithmetic, owner-flag meaning or runtime partition count.
No captured code runs. Three corruptions flip a LEA displacement, a push
register and the per-chunk landing offset in memory.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-new23-risk-530-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/530-replay.log && cmp "$p/offline.log" work/530-replay.log
python3 -m pytest -q tests/test_risk_rank_scan_115.py
```

Replay uses rustc +1.95.0, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=12,
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0", ThinLTO and
256 dependency units. Cargo command in offline.log. The verifier feeds
main.rs followed by scan_test.rs to rustc --test over stdin with Cargo's
actual rlibs. This preserves the prior packet's source digest. The object
comparison uses the unmodified release crate and the previous packet's
ELF reader. Python requires Capstone and pyelftools.

make doctor passed. make verify stopped at verify_packets.py on
../../../src/exchange/src/perp_trade_limits.rs on the tested base.
Earlier 8833ec0d4c stopped on src/node115-frame-stream/src/lib.rs.
An interim inline test invalidated the existing main.rs digest and was
moved here before final validation. Existing rank-scan pytest passed 4/4.
No hosted checks or full suite claim.
