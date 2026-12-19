# RE-007 #3916 · Which EMA readers are reached from the two Oracle decoders?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 9a8b13e0d13c47129ab237687c483e1f2b1f145d.
Two previously unregistered derived implementations qualify outside their
RELA fields. All addresses are ELF VAs with exclusive ends. No gate change.

| Rust implementation | Complete FDE | FDE record | Raw equal | Outside fields | Placed |
|---|---|---|---:|---:|---:|
| PxEmaTracker::deserialize | 0x2d17770..0x2d17781 | 0xd90f10 | 9/17 | 9/9 | 17/17 |
| MidToSpotOracleEmaTracker visit_seq on bytes | 0x2ffba20..0x2ffbcb2 | 0x11c5e98 | 595/658 | 590/590 | 658/658 |

## Evidence

The [type table](../RE-001-node115-function-owners/type-owners.tsv)
assigns PxEmaTracker to risk but splits MidToSpotOracleEmaTracker.
For these two specific instances the [compiled Oracle roots](../RE-007-risk-oracle-dispatch/)
supply concrete call chains. As for [Oracle visit_seq](../RE-007-risk-oracle-sequence/),
register the derived readers under risk. No parent or helper credit.
[offline.log](offline.log) includes each source and target hash, E8 call
site, both complete reader byte pairs, data and unwind records.

* 0x1b2a7f0 calls 0x1a38190 at 0x1b2abde and 0x1b2ca94. The next three
  calls at 0x1a38373, 0x27e9839 and 0x1a03c99 reach 0x27e9750,
  0x1a03590 and 0x2d17770. This last function loads 0x616a72 into RDX,
  sets ECX to 12 and tail-jumps to 0x17c7090. Both source and target
  have the exact name `PxEmaTracker` in that span.
* 0x31d2240 calls 0x3373a10 at 0x31d27fe and 0x31d42f4. The caller
  stores start, end and zero count at stack +0xe0 through +0xf0 and
  calls 0x2ffba20 at 0x33746c7. The two length errors reference
  0x6464db0 → 0x79754b, `struct MidToSpotOracleEmaTracker with 2 elements`,
  and Expected vtable 0x64624d0 → 0x5c4f180 (slot +24).

### Byte-slice outcome

At 0x2ffba37 and 0x2ffba40 a null or exhausted cursor selects index
zero for 0x2f7fe90. Otherwise, with that initial count, 0x2ffba93
passes the first unsigned byte to 0x3601d00. Its single normal return
writes qword 1 at result +0 after the call to 0x3046740. The caller
tests the low byte at 0x2ffbaaf. The nonzero path copies the error
payload and writes 0x8000000000000001 at output +0. Thus **no valid
byte slice reaches the second field** under ordinary return and stack
preservation. This says nothing about normal array or map inputs.

The emitted second-field code still matters for identity. 0x2ffbb26
calls 0x38dc7d0, while a missing second byte selects length index 1.
Both 125-byte child objects have the same pre-link hash. The target
vtable slots distinguish them. 0x6466a40 +24 selects 0x36cce90 and
`a map or a sequence of tuples`. 0x646c510 +24 selects 0x38dbb20 and
`struct ErrDurGuard`. These agree with the inferred map and guard in
[oracle_hip3.rs](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/l/src/oracle_hip3.rs).
No EMA arithmetic or price unit is inferred.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc and Cargo 1.95.0, LLVM 22.1.2 and cached dependencies.

```sh
p=research/work-items/RE-007-risk-oracle-ema
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/risk-ema.log
cmp "$p/offline.log" work/risk-ema.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) reuses the Oracle packet's Rust model, iterator sets
and [lockfile](../RE-007-risk-spot-clearinghouse-sequence/Cargo.lock).
The only compiler flag addition maps the serde_core vendor path to the
prefix at 0x4366e1. Without it the object path is 60 bytes and the
24-byte Location at 0x6473f88 fails comparison. With it the 64-byte
path and line 1096 column 17 agree. To repeat this negative control,
run [the earlier reader-data build](../RE-007-risk-reader-data/run.sh)
and pass its output directory from oracle-dispatch.dir to verify.py.

The offline build uses opt-level 3, overflow checks, 16 CGUs, ThinLTO
import limit 75 and a no-op final linker. No probe or capture runs.
Initial export adds --write to run.sh and runs make catalogue after
registration. Two builds per iterator set must agree. Across checkouts
only compiler symbol identifiers are indexed by first occurrence for
record comparison. The complete object bytes must remain identical.

## Implementation and limits

[verify.py](verify.py) follows each PLT32 by symbol and checks the
intermediate complete bodies outside RELAs. [records.json](records.json)
lists the two new bodies' 19 four-byte PC32, PLT32 and GOTPCREL fields
and all raw differences. [bodies.bin](bodies.bin) contains unplaced
STT_FUNC bytes. S+A-P with A = -4 uses checked target destinations.
All 675 bytes then agree. A low-bit flip per byte, both shifts per
function and each single destination increment fail exact comparison.
Only 76 in-field flips survive masking. CIE, CFA program, personality,
LSDA, types, filters and sites agree, including six call-site rows
at 0x2975c0 for the byte visitor. The thunk has no LSDA.

Five direct helpers qualify outside their own fields. The iterator
0x3906900 remains 958 vs 938 bytes in this build. The verifier checks
the three GOT destinations and the unwind stub through its jump slot.
The exact linker layout, transitive calls and data, runtime dispatch,
whole-component denominator and identity remain open. Next isolate the
iterator retained for the map cleanup at 0x2ffbc66.
