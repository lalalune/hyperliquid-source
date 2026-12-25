# RE-009 #3910 storage · checkpoint copy source rejection

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fad0b346702b479f4d9507c79c88a39a73bef98. The standalone
DbHome::prepare_checkpoint_backup now formats the failed source through
the same LimitedDisplay adapter as restore. Its io::ErrorKind remains a
local API choice.

## Evidence

See ../guarded-preflight/target.log for the call at ELF VA 0x44684dc
and 0x1502928 branch on source failure. In the FDE [0x15028f0,0x1502b78)
the saved source pair at rsp+0x90 is referenced at 0x1502aeb.
comparison.log shows its formatter 0x15ebba0, record 0x438840 (22 literal
bytes then one argument), wrapper 0x14ce760 and error construction.
The wrapper initializes 0x2710 bytes and appends the five bytes at
0x464cab on exhaustion. Its writer slot +24 backs up across continuation
bytes before dispatching the prefix. The supplied source includes the
literal /EvmState suffix, even after a trailing slash.

## Implementation and comparison

The Rust harness instantiates the repository's bounded writer over
fmt::Arguments. Two ThinLTO builds produced identical comparison output.
Full target FDEs versus linked ELF function symbols follow. Offsets are
four-byte PC-relative fields with emitted relocation records in comparison.log.

| VA | Method | Raw equal | Mask offsets |
| --- | --- | --- | --- |
| 0x14ce760 | Display | 100/120 | 26,38,45,61,103 |
| 0x14cd3b0 | write_str | 73/73 | none |
| 0x14c3e40 | write_char | 251/251 | none |
| 0x14c3f60 | write_fmt | 11/19 | 9,15 |

435/463 equal before masking. All 435 unmasked bytes agree. The two
PC32 writer references resolve to the same table within each image.
The 24-byte header, three RELATIVE method destinations, one-field template
and suffix were checked. GOT calls resolve through the recorded slots.
The bodies of 0x1688720 and 0x1680500 remain outside this comparison.
All four windows are already registered under foundation. This adds a
storage caller binding only. No new registration or gate is requested.

## Reproduce

From repository root with Rust 1.95.0, binutils 2.42, Python 3.12.3 and
Capstone 5.0.7, run

```sh
q=research/work-items/RE-009-second-checkpoint-copy-115/source-rejection
bash "$q/rebuild.sh" >work/rebuilt3910.log && diff "$q/comparison.log" work/rebuilt3910.log
bash "$q/run.sh"
bash "$q/checks.sh"
```

Only synthetic host fixtures and independent code run. The captured
ELF is read statically. before.log used the same probe at the base and
failed all five message checks. after.log passes trailing slash, Unicode,
9,999 bytes, exact exhaustion and a split UTF-8 boundary. The probe
also checks that no parent was created. checks.log summarizes 64 focused
tests per profile and the earlier packet controls. compare.py rejects
one low-bit flip per byte including redirected masked operands.

Global make verify passed on the preceding increment. During catalogue-check
tools/byte_progress.py:390 reported missing evidence pins. At this base
node115-small-body-421a740 and node115-small-body-2a9fee0 reference
RE-012-node115-small-bodies-03/records.json without a pin. No registry edits.
The entire copy adapter, unwinding, non-UTF-8 input equivalence and
recovery after interrupted execution remain open. Next compare the
copy adapter's command failure return through 0x44684ef.
