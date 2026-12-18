# RE-007 #3916 · Why does the spot decoder pass the address of the I/O error?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk, base c4898211e5. ELF VAs, exclusive ends. One new rust-core
dependency under risk, no first-party or helper credit. The two
comparisons through the [exchange decoder](../RE-010-i3919-exchange-decoder-links/)
are controls only. All three compile from the same spot reader.

| Result map value in model | Target FDE | Raw equal | Outside RELA | Placed |
|---|---|---:|---:|---:|
| SpotUserState | 0x30138b0..0x3013a38 | 339/392 | 336/336 | 392/392 |
| SettledOutcomeSpec | 0x301ffc0..0x30200e0 | 239/288 | 236/236 | 288/288 |
| SettledQuestionSpec | 0x30205c0..0x30206e0 | 239/288 | 236/236 | 288/288 |

## Observations

[offline.log](offline.log) records complete object and target text, caller
hashes and call bytes, helper comparisons, frame programs, jump tables,
data and negative builds. [records.json](records.json) retains every
field, addend, destination and raw difference. [bodies.bin](bodies.bin)
contains the three independently compiled pre-link bodies in table order.

The [SpotClearinghouse root](../RE-007-risk-spot-clearinghouse-dispatch/)
at 0x31b5450 calls 0x31541c0 at 0x31b5bdb and 0x31b62de. The latter
decoder calls 0x30138b0 at 0x3154954, 0x3154afe, 0x3154b10 and 0x3154b2e.
The verifier follows the object symbols along these direct calls, checking
every caller's full text outside RELAs. This distinguishes the 2,433-byte
caller from two others with the same extent.

* The qword at +0 selects the error arm when equal to 0x8000000000000000.
  On that arm the byte at +8 indexes seven signed dwords at 0x657678.
  Tags 0 and 1 enter +0x3f, which adds 16 to the incoming pointer and
  tail-jumps to 0x3025e80. Tags 2 through 4 and values above 6 return
  at +0x108. Tags 5 and 6 enter +0xe5, testing the allocation size at
  +16 before releasing the pointer at +24.
* In the map arm the loop advances by 112 at 0x3013976 and calls
  0x3d82250 at 0x301397d. The multiplication at 0x301398c uses the
  same stride. The vector cleanup at 0x3008ab0 agrees outside its
  fields. The bucket helper at 0x3d82250 is 248 versus 362 bytes and
  remains open. It lies beyond this lane's interval.
* The same root calls the exchange reader 0x3089400 at 0x31b63ea.
  That reader reaches 0x3339990 and 0x31ef750. In all three 2,433-byte
  decoders, E8 at +0x794, +0x93e, +0x950 and +0x96e selects the respective
  destructor. The other two tables at 0x6588d8 and 0x65892c have the
  same tag grouping and use the same I/O callee. Their pre-link text
  differs at +0xa4 and +0xf2. The shifts by 6 and 5 followed by tripling
  give distinct 192 and 96 byte strides. The exchange type names are
  inferred from this route and the model. No exchange window is added.

## Compiled comparison and controls

[run.sh](run.sh) reuses the dispatcher setup and its retained iterator
set. [capture.rs](capture.rs) adds a separate Serde sequence consumer
taking the address of the standard I/O error destructor. This keeps
the pointer ABI visible in the dispatch compilation unit. No target
destructor is written by hand. In the control the same address is
taken in main alone. The 392-byte build then differs at +0x40 and
+0x41, loading the field into RDI instead of taking its address.
The two 288-byte comparisons become 285 bytes. This establishes one
sufficient compiler context. The target's actual consumer is unknown.

Two positive builds must agree. Only the 14, 13 and 13 four-byte
text RELAs are masked. The [EMA checks](../RE-007-risk-oracle-ema/)
apply S + A - P with observed destinations and addend -4, reject both
one-byte shifts per body, every single low-bit flip and every redirect.
Only 160 in-field flips survive masking. The three jump tables use
21 further PC32 entries checked against the object text section and
individually redirected as negative controls. The two panic Locations
at 0x647a820 and 0x647a910 both resolve to the 69-byte hashbrown path
at 0x43b901. Omitting the hashbrown remap fails at 0x647a820.

FDEs 0x11c92fc, 0x11cbd8c and 0x11cbfd4 agree through CIE, CFA,
personality, LSDA, six call-site rows each, types and filters.
The shared I/O drop at 0x3025e80 also agrees after placement of its
five fields and has matching unwind. The allocator slot, checked-add
and cleanup panic slots and unwind stub are checked. Remaining limits
include indirect I/O payload methods, the bucket mismatch, transitive
helpers, linker layout, original Rust types and runtime behavior.
Component identity remains open.

## Reproduce

From the repository root, Python 3.12.3, pyelftools 0.33, Rust and
Cargo 1.95.0, LLVM 22.1.2. Offline locked dependencies, opt-level 3,
checked overflow, 16 codegen units, ThinLTO import limit 75, no-op
final linker. No probe or captured binary execution. Initial export
adds --write to run.sh and runs make catalogue after registration.
Across checkouts only compiler symbol identifiers are indexed by
reuse pattern. Archived object bytes must repeat exactly.

```sh
p=research/work-items/RE-007-risk-spot-result
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/risk-spot-result.log
cmp "$p/offline.log" work/risk-spot-result.log
python3 -B "$p/register.py"
make verify catalogue-check
```
