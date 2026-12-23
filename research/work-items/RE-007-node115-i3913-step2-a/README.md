# RE-007 · #3913 · Fill-fee distribution at 0x3c1ae50

**Partial result for fees.** The indexed Rust build moves from 1,264 to
1,321 bytes against the 1,320-byte distributor. It recovers the diagnostic
arguments, keyed recipient handoff, both cutoff checks and the split conversion.
The remaining code differences outside the row loop are twelve PC-relative
displacements explained by the one-byte layout shift. The loop itself still
has different instructions. Zero raw matches, zero placed matches, one
unmatched full function. No registration, new helper count or gate request.

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `ad57256cb8bdb283786f717dc0d89eaaab1ae9a2`. MIT.
All coordinates below are unrebased ELF virtual addresses with exclusive ends.

## Evidence

- Change types: non-ui
- Proof of change: [Historical shard row](baseline.json), [Rust](distribution.rs)
  and [complete raw records](records.json). The verifier reproduces the
  registered object extract byte for byte before comparing the new build.
- Test results: Two identical offline candidate objects. Both static traces
  and the native indexed Rust fixture agree on 1,047 cases and 3,622 ordered
  reports in the projections below. All six changed branches were detected.
- Runtime logs: [Offline commands, tool versions and hashes](validation.log).
  Only independently built Rust ran. The captured image was parsed as data.

The [indexed distribution](../RE-004-fees-indexed-distribution/) was still
an extent mismatch in `research/byte-windows/fp-fees.json` on the initial
checkout and at `096c7dee79fc1dac5e138402b8983d7c1cf10883`.
The [separate 1,302-byte attempt](../RE-004-node115-fee-distribution-identity/)
used stand-in maps. It identifies the conversion and loop as open.
The [row study](../RE-004-fee-active-scaling-rust-115/row-credits/)
already covers ordered effects. Prior [pair A](../RE-007-node115-i3913-pair-a/)
covered a writer and [pair B](../RE-007-node115-i3913-pair-b/) covered discount
frames. The [secondary](../RE-004-i3913-fees-rebuild-secondary-credit-link/)
and [extra](../RE-004-i3913-fees-rebuild-extra-credit-link/) bodies already
have conditional placed matches. The latter is never called by this function.

## Reproduce

From the checkout root with the base Git object, rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, Python 3.14.10, Capstone 5.0.7,
pyelftools 0.33 and GNU tar installed locally.

```sh
set -eu
p=research/work-items/RE-007-node115-i3913-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2021 --check "$p/distribution.rs" "$p/report.rs"
```

Moving the checkout changed compiler-generated Rust and LLVM label hashes.
The original raw report and validation log are preserved. The verifier writes
the fresh raw report, then compares all fields with the archived JSON after
one-to-one renaming of those relocation label hashes within each object.
Symbol indices, destinations, literal bytes and code bytes remain exact.

[build.sh](build.sh) extracts [selected paths](inputs.txt) from the base
under `work/i3913-step2-a/input`. This pins even the transitive Rust sources
while other registrations land. Replay has no current HEAD or live registry
condition. Cargo builds the existing indexed-credit lockfile offline with
one job, including vendored indexmap 2.10.0 and hashbrown 0.15.4.
The baseline and both serial candidate compilations share that dependency
build. Each gets a scratch copy of the original ledger with a distribution
module added. The native fixture links the first candidate rlib.

Both use edition 2021, -O, overflow checks, one codegen unit and no LTO.
For the candidate, PIE gives local direct calls. LLVM
`-rotation-max-header-size=0` and `-disable-lsr` retain the top-of-loop
pointer test. `-x86-cmov-converter=false` preserves the two conditional
moves. `-disable-early-taildup` shares a cursor move on the back edge.
Without the last flag the experiment yielded 1,324 bytes. These are
comparison options. Original compiler options and source types remain inferred.

## What changed

[verify.py](verify.py) checks the header and FDE at `0xe513fc` covering
`[0x3c1ae50,0x3c1b378)`, plus calls at `0x3c10bc9` and `0x4489d83`
inside their decoded caller FDEs. The 120-byte input and 32-byte split rows
follow the earlier indexed model. The stack allocation now agrees at 0xa8.

* The old probe puts 1 in EDI at +0x42b and +0x44e for subtraction.
  The target and this build put zero there for all six distributor reports.
  The [test sink](report.rs) distinguishes the source Locations instead.
  The first subtraction can borrow and report, clamp to zero and still
  report the protocol subtraction. At `0x3c1b0e1` RSI receives the pointer
  to the primary key at record +16. The new helper keeps this argument
  live via black_box on vacancy. The callee at `0x4718060` overwrites RSI
  in its third instruction. The pointer handoff alone establishes no use.
* The loop maps each row to a copied key and an optional payout. A valid
  zero still calls credit. The target tests the fraction at `0x3c1b20d`
  and `0x3c1b26a`. The Rust object does so at +0x3a4 and +0x401.
  Both use the original total to multiply and the remaining balance to
  admit a payout. Both have two signed truncations, a sign-mask merge,
  cmovb and cmova. Numerator 101000 on 7 pays 7. At 101001 all 7 go
  to fallback. At total 18446744073709551600 a 100000 row rounds to
  2^64, saturates and fails the budget check.
* The old two GOT calls are now direct. The row adapter compiles to one
  five-byte PLT32 tail jump to the existing borrowed credit method.
  Placement explicitly binds both symbols to `0x3c1a250` after checking
  this jump. The target calls it at `0x3c1b29b` and `0x3c1b315`.
  The placed object calls it at `0x3c1b29f` and `0x3c1b316`.

## Placement and residual differences

The comparison takes the complete STT_FUNC, with every section byte and
all 42 real RELA entries. It uses S + A − P for 12 PLT32 calls and
24 PC32 fields (18 pool references and six Locations), and the GOT slot
instead of S for six GOTPCREL calls. All fields are four bytes with addend
−4. Symbols determine call roles, constant contents determine pool
addresses, and Rust source lines 33 and 45 bind to `0x6487478` and
`0x6487460`. The target's RELATIVE slot `0x64e4ea8` resolves to
`0x4524e40`. Neither diagnostic data nor helpers are linked into a node.
No masks, truncation, padding or aligned coverage for the unequal bodies.

| Code region | Target | Rust at comparison base | Observed difference |
|---|---|---|---|
| Entry through total test | 0x3c1ae50..0x3c1b13a | same | 173 instructions, five forward branches displaced by +1 |
| Row setup and loop | 0x3c1b13a..0x3c1b30a | 0x3c1b13a..0x3c1b30b | 464 versus 465 bytes, 92 versus 93 instructions |
| Fallback, return, two cold reports | 0x3c1b30a..0x3c1b378 | 0x3c1b30b..0x3c1b379 | 28 instructions, seven displacements decreased by one |

The twelve fields are decoded to verify the actual landing sites. The
24-byte CIE agrees raw. The 80-byte object FDE has its own PC32 relocation
at +8. After placement of that PC and the CIE distance only +12 (extent)
and +52 (advance to epilogue) differ. Unwind identity remains open.

## Controls and limits

[traces.py](traces.py) observes the pinned instruction interpreter, first
on the target and then on the placed Rust distributor. Both follow the
same decoded secondary helper using synthetic map stubs. The observer
checks key pointers at record +16, stack +144 and record +72, token,
amount, ordered diagnostics, touched cells and final words. The native
fixture independently checks map sizes, presence, five active words per
user, secondary totals and ordered arithmetic report kinds. It has no
machine argument trace. Stub occupancy is fixed per scenario, including
when an initially absent address recurs. No claim of map internals,
report side effects, global layout, vtables or whole-ELF identity.

The two traces include 1,088 row and 988 fallback calls, including 316
and 192 zero amounts respectively. They expose a real ordering difference
on all 1,748 row visits. The target copies the recipient before reading
the numerator. Rust reads the numerator first. The observer records a
128-bit read as two 8-byte loads. Only `0x3c1b230` and its Rust counterpart
were unvisited (292/293 and 293/294). For admitted rows, nonnegative
finite inputs bound the product by 1.01 times 2^64, far below binary64
overflow. Thus the infinity/unordered fallback is unreachable under the
assumed ordinary floating-point environment.

Changing either cutoff branch or the subtraction guard to reject equality
changes ledger effects on each body. All 42 shifted destinations, a swap
of addition/subtraction Locations preserving reference counts, a carry
redirected to a valid return block and two changes of extent are rejected.
During development the first source archive missed five cross-crate files
included by path. Compiler dependency records supplied them. Capstone
reported two-byte displacement sizes on four 66-prefixed operations.
Replay checks the trailing four bytes against the signed decoded operand.
The interpreter's split 128-bit loads were also accounted for before the
logged replay. Existing vendored Cargo warnings are recorded.

The next question is which Rust iterator preserves the early 20-byte key
copy and the target's cursor update while retaining both floating-point
guards. The coordinator owns repository-wide checks. No hosted PR lookup
or submission was performed.
