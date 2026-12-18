# RE-007 #3916 · Can the special-price duration check accept a zero converted price?

Risk · Linux x86-64 node #115 · SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 271f9c2323. Complete FDE 0x366f900..0x366fbe4,
file 0x366e900..0x366ebe4. The 740-byte independent Rust comparison
has **464 raw-equal bytes, 276 differences, no masks**. Unmatched.
No new credit for shared helpers or for a suffix. No gate change.

## Evidence

[offline.log](offline.log) gives the caller slices, full target and object
instructions, provider instructions, FDE boundaries and control results.
All code addresses are ELF VAs. [records.json](records.json) contains every
mismatch offset, object relocation, target reference and interpreted CFI row.

The [earlier boundary tests](../RE-007-node115-reference-oracle-boundaries/)
exercise a zero current price at the local ratio check. The check itself
guards only the stored price. **The provider excludes a successful zero**
under the normal-call and valid-storage assumptions below.

* At 0x538141e and 0x5381496 the caller sets ECX to one or zero,
  places the proposed double in XMM0, and uses slot 0x64e64a8.
  Each nonzero AL skips the store. In 0x366f900 the call at 0x366f920
  forwards XMM0 and copies ECX into ESI. The RELATIVE entry for
  0x64e8cc8 resolves to 0x4209430..0x42096c9. At 0x420943b the
  provider reads XMM0 as bits. The sign-cleared comparison with
  0x7ff0000000000000 sends NaN and infinity to tag 176.
* At 0x42095a7 a result tag of 418 from the preceding call is necessary.
  At 0x42095b0 the qword at stack +40 enters RAX. TEST and JE at
  0x42095b5..0x42095be send zero to 0x42096b8, which writes tag 173.
  The fallthrough stores that qword at result +8 and tag 418 at +0.
  The verifier decodes the whole provider, checks all four direct tag stores
  and removes each required fallthrough edge separately. In each case the
  sole success store becomes unreachable from entry. This assumes ordinary
  returns, preserved RBX and no mutation of the result by cleanup through
  an alias. The decimal conversion and its rounding remain unresolved.
* At 0x366f93f other tags request cleanup at 0x36dae30. A separate
  configuration lookup uses owner +64 and 0x64e8cc0 → 0x4209a50.
  Tag zero reads the flag, one forces false and two exits. Key bytes
  start with zero and the selector. The tree at 0x35bf030 and deque at
  0x4558710 yield a value with the stored price at +48. Only a strictly
  smaller relative deviation than the nonnegative tolerance clears the
  tracker via 0x3ce7650. Equality goes to the duration path.
* At 0x366fb10 and 0x366fb18 the calls to 0x3cc83c0 and 0x3f15c10
  yield the tracker pointer. The 12 bytes at +8 receive the current
  record if the first dword is zero. The 12 bytes at +20 always receive
  it. Slot 0x64e0fc0 → 0x162a290 supplies signed components in RAX
  and EDX. Negative whole and positive fractional parts trigger an
  increment and subtraction of one billion before conversion to doubles.
  A strictly exceeded limit and active flag request code 8 through
  0x64e4ea8 → 0x4524e40. The active flag survives normal return.
  See the [previous persistence analysis](../RE-001-node115-reference-oracle-persistence/)
  for the truth table and entry context.

## Implementation and comparison

[evaluate.rs](evaluate.rs) and [books.rs](books.rs) are MIT object probes.
Separate key types model by-value scratch copies and a borrowed key.
The selector names, policy enum, signed time units and pointer types are
inferences. RDX, XMM1 and R8 at entry are modeled as unused extra arguments.
The four direct forwarding functions and four imported declarations preserve
call boundaries only. The two alloc searches in the same build are raw equal
over 338 and 761 bytes with 8 and 9 equal CFI rows. No second registration.
No recovered Cargo graph, linked placement or captured execution.

Both main extents have 15 equal interpreted CFI rows and no LSDA.
The object delays loading the converted price until success, tests the
disabled policy first and reloads price separately on each lookup path.
From offset 0x165 (0x366fa65) through return, 339 of 339 bytes outside
eleven four-byte object RELA fields agree. This diagnostic excludes the
fields listed in records.json only for that suffix. All five numeric
constants agree. The Location at 0x6468b20 resolves via 0x447094 to
l1/src/clearinghouse/oracle/reference_oracle.rs:211:25. The object uses
its own file and line. Data placement, helper behavior, exact unwind bytes
and whole-function qualification remain open. No vtable is established.
Next test whether a shared result enum and cleanup implementation retain
the provider qword in R15 across the first branch.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0. The verifier logs
the compiler commands, uses a no-op linker and compares two fresh builds.
It rejects mutated call and data references, the zero branch and success
tag, truncation and a changed duration branch. Three additional builds
change each strict comparison and the success tag separately. The duration
and tag controls retain length 740. Initial export adds --write to verify.py
and runs make catalogue after registration.

```sh
p=research/work-items/RE-007-risk-oracle-special-duration
taskset -c 0-3 python3 -B "$p/verify.py" >work/duration.log
cmp "$p/offline.log" work/duration.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```
