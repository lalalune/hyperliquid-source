# RE-004 #3913 · FeeTracker referral code registration and replacement

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline fd1b342de7789485993657e0d1fc6fcc4bc01365.

Can the [referral-by-code implementation](../RE-004-node115-set-referrer/)
and [volume fold](../../../src/node115-fees/src/referral_total.rs) also
reproduce registration? [register.rs](register.rs) joins them in a temporary
copy of the locked comparison crate. The code uses the actual IndexMap,
compact/tree maps and a projected 224-byte user row. No edits to those inputs.

## Evidence

Change types: non-ui

Proof of change: [Raw ELF VA ranges, complete parent bytes, object symbols,
references and exception tables](census.json) and [unplaced extracts](bodies.bin).

Runtime logs: [Two independent offline ThinLTO builds](offline.log) and
[compiled fixture checks](tests.log). No capture executed.

Test results: 12 Rust tests pass. The 2,880-case differential matrix agrees
with [the earlier logical implementation](../../../src/node115-referral-code/lib.rs).
The parent is **unmatched**. The new fees registration records only the
extent mismatch. No additional credit for helpers or twins, no gate change.

### Observations

The .eh_frame FDE at 0x12435c0 spans [0x3c193d0,0x3c1a24b). Linear Capstone
decoding reaches its end. The nine decoded indirect call sites in offline.log
use slot 0x64e6a38, R_X86_64_RELATIVE to the start. The first and last
are 0x285c771 and 0x550023d. The register call at 0x3c19e84 inside the
function uses r13 loaded at 0x3c19e59 from 0x64df4a0.

The zero mode tests volume before length. It calls 0x4716f00 on the user
map at +0xb0 and folds the token ledger at row +0xa0. The compare at
0x3c1961a uses 1,000,000. Missing and low volume both reach tag 0xa9.
The two length checks compare byte count with 100. Entry calls on +0xf8
at 0x3c1941c and 0x3c19665 precede code entry on +0x118 at 0x3c196ec.
A vacant address at 64 compact entries converts to a tree even if the
code is then rejected. This independently exercises the
[collision conversion observation](../RE-010-node115-referral-code-source/collision-conversion/).
The replacement path checks 20 owner bytes at 0x3c19936, removes the
old code, inserts the new one, updates the quota at +0x48 and clears
+0x40. The history and +0x38 survive.

### Implementation and comparison

The prior [static study](../RE-010-node115-referral-code-source/) supplies
the interpretation and 40 semantic mutation controls. checks.rs compares
the status, every indexed code, every record and the seeded history across
0/31/32/63/64/65 initial entries, both volume representations, missing,
below, equal and overflowing volumes, both modes, inconsistent owners,
embedded NUL and 100/101-byte UTF-8 codes. Changing the volume test to
reject equality fails the matrix. Expectations are a separately authored
Rust projection informed by static evidence. No native oracle was used.

The release harness uses rustc 1.95.0, 64 CGUs, opt-level 3, overflow checks,
ThinLTO, indexmap 2.10.0, chrono 0.4.38 and tikv-jemallocator 0.6.0.
Passing the address by value gives 3,697 bytes versus 3,707. The stack
allocation at +10 is 0x1a8 versus 0x1f8. The target materializes the
80-byte new record at rsp+0x190 before the representation branch at
0x3c199dc. The object builds it separately in each arm. A borrowed
address gave 3,690 bytes with an earlier copy. No masks or prefix claim.

The object RELA ordinals in census.py select the actual symbols used by
registration, including two binary searches and two distinct entry paths.
This disambiguates equal-sized helper candidates. Twelve complete helper
FDEs give 7,128/7,529 raw-equal bytes. All 103 four-byte fields are
PC32, PLT32 or GOTPCREL with addend -4. Binding each to the recorded
destination reproduces every byte. The separate 0x3c17590 comparison
still gives 2,522/2,601 raw and 22 bound fields. The verifier compares
emitted exception tables at the FDE LSDA pointers and rejects a low-bit
flip at every placed byte. Both builds agree on the extracted records.

### Limits

The observed destinations constrain comparisons, not independent link
predictions. The code-registering parent has different register allocation
and an extra allocation failure edge. Its call associations are inferred.
The 0x455c290 search is alloc code. All helper results here are supporting
comparisons only. No vtable dispatch was identified in the parent.
The find and tree iterator wrappers, overflow backend, deeper helper
implementations, panic data, unwind rows, allocation failures, global
placement and full fees ownership remain open. Next isolate when the
vacant entry insertion is inlined relative to aggregate scalarization.

## Reproduce

Run from the repository root on x86-64 Linux with Python 3.12, Capstone
5.0.7 and a fresh work/referrer-build. The test runner uses rustc directly
against the release dependencies. It removes elapsed time from the test log.

```sh
p=research/work-items/RE-004-fees-register-referrer
q=research/work-items/RE-010-node115-referral-code-source
bash "$p/build.sh"
python3 "$p/census.py" >work/registration.log
diff -u "$p/offline.log" work/registration.log
bash "$p/test.sh" >work/registration-tests.log
diff -u "$p/tests.log" work/registration-tests.log
python3 "$q/verify.py"
python3 "$q/collision-conversion/replay.py" | sed 's/ *$//' | diff -u "$q/collision-conversion/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write to regenerate the object extracts and records.
