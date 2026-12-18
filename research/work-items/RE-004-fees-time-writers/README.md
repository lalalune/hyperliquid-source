# RE-004 #3913 · Referral timestamp writers at 0x3c1f100 and 0x3c1f260

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 49164dcff88874087bd657a574e597c929f5dc32. Can one
independent Rust implementation reproduce the two direct users of the
out-of-line Time serializer under the referrer_states key?

## Evidence

Change types: non-ui

Test results: two locked Rust builds agree. Both complete FDEs match
after binding six ELF references each. 572 of 611 bytes agree raw.
One Rust test checks 20 encodings. All 611 low-bit changes are rejected.

Proof of change: [object bodies](bodies.bin), [target bytes, symbol names,
RELA fields, observed destinations, helper comparisons and frames](census.json).
The [owner inventory](../RE-004-node115-fees-owner-inventory/) lists both
as fees-exclusive. These are different writer specializations. The 278-byte
writers at 0x5197c10 and 0x2766d10 call collect_str directly and receive
no additional credit here.

Runtime logs: [static replay](offline.log), [Rust fixtures](tests.log).
Only the independent Rust test runs. No captured executable runs.

### Observations

All addresses are ELF VAs. At 0x3c1450c the state serializer loads
referrer_states from 0x7b9cba, length 15. It selects r15+0x8d0 at
0x3c1452a and calls 0x414f2d0 at 0x3c145c5. The latter calls 0x3c1fd80,
which loads s from 0x7b9b41 at 0x3c1ff2b and calls 0x4191f60 at 0x3c20032.
One path reaches 0x3c1f260 directly at 0x4192308. The other passes through
0x41bcd10 at 0x419219e, then reaches 0x3c1f100 at 0x41bce48. The
direct-call scan finds one incoming caller per writer. 0x41bcd10 also
has 0x4164080 as a caller. The scan uses E8 candidates within .text and
decodes the six reported edges from the enclosing FDE starts with Capstone.
It cannot exclude indirect uses.

| Complete interval | FDE | Writer | Raw equal | PLT32 offsets | PC32 offsets |
| --- | --- | --- | --- | --- | --- |
| [0x3c1f100,0x3c1f252) | 0xe5185c | owned | 319/338 | 71,117,213,282,321 | 194 |
| [0x3c1f260,0x3c1f371) | 0xe518a8 | borrowed | 253/273 | 71,113,160,192 | 147,173 |

Both examine three dwords against (0xf6401a,0,0), counting zero fields
on equality and one otherwise. The owned variant branches on serializer
offset +0x1b, emits a1 74 directly when named, and can call 0x43bd910
at each capacity boundary. The borrowed variant checks +0xb and uses
0x41c6110 with t at 0x7b9b60. Each passes Time at 0x459f78, length 4,
to its value writer. This bypasses the ten-byte _ExtStruct case. The
target normal branches call 0x41b0e20 and 0x41b0a80. Both extension
branches call 0x41b0d00 and can return the 14-byte expected tuple error.

### Implementation and controls

[build.sh](build.sh) extends copies of the locked
[fee harness](../RE-004-node115-fee-day-parent-owned-rmp/harness) at
the binary crate root. [writers.rs](writers.rs) uses chrono 0.4.38,
serde 1.0.229 and rmp-serde 1.3.0. The inferred epoch is the default
NaiveDateTime. A generic default comparison and a shared newtype writer
recover the epoch check and the direct calls. UpdateTime is a harness-only
second name of length ten to retain the extension path through optimization.
It is not attributed to the node. A library-crate variant gave indirect
calls and 339/274 bytes. Using only four- and nine-byte names in the root
experiment gave 320/261 bytes. These trials are excluded from the census.

[checks.rs](checks.rs) covers the epoch, next nanosecond, adjacent seconds
and following day in compact and named forms for both writers. The
[census](census.py) compares complete post-ThinLTO STT_FUNC bodies without
padding. Each field is four bytes, addend -4. It checks the source symbol
or literal, the target call start or data address and all unmasked bytes,
then writes the observed displacements into a scratch copy and requires
exact equality. These are observed bindings, not predicted link addresses.
The 24-byte CIEs match. The 76- and 72-byte FDEs match outside their CIE
and initial PC fields at +4 and +8.

### Helper results and limits

The verifier follows the referenced symbols through both builds. The
reserve and finish_grow bodies at 0x43bd910 and 0x43bd550 agree at
130/142 and 217/233 raw bytes. Each ordinary collect_str body agrees at
294/337 bytes, and the shared extension path at 232/275. Two symbols
for the extension branch yield identical object bodies and are counted once.
All five match after binding their actual four-byte ELF fields.

Each collect_str specialization references the 48-byte String fmt::Write
table at 0x64820f8. Its object bytes match the unrelocated target table,
including size 24 and alignment 8. Four R_X86_64_64 object entries with
zero addends correspond to R_X86_64_RELATIVE slots at +0, +24, +32 and
+40. The instructions be54000000 ff5020 pass the letter T to the +32
method after formatting the date. The table supplies 0x41258d0 unless
the preceding formatter changes that pointer. All four symbol bodies
match after relocation binding. The destructor at 0x41c6fd0 agrees at
17/21 bytes raw, write_str at 0x41259e0 at 101/108, write_char at
0x41258d0 at 267/270 and write_fmt at 0x44dcd70 at 12/19. The two
growth paths refer back to the same reserve symbol as the owned writer.
The helper checks resolve ten GOT slots to R_X86_64_RELATIVE addends
and verify the GLOB_DAT memcpy import at 0x64df508. No helper credit.

In this build the newtype wrappers are 189 versus 172 bytes and have different stack
sizes. Map and array headers measure 317 versus 291 owned and 670 versus
713 borrowed. Borrowed write_str measures 1266 versus 1270. Helper unwind
metadata, the nested write_fmt table at 0x648c4f0, deeper targets, error data, whole-image placement and the fees denominator remain
open. No gate change. The wrappers have independent
registrations in action-wire-i3912-direct-serializers.json. Next compare the
method table reached at 0x648c4f0.

## Reproduce

Run from the repository root with fresh work/fees-time, Linux x86-64,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. The original manifest
selects opt-level 3, overflow checks and ThinLTO. Cargo runs offline with
Rust 1.95.0, four jobs and saved objects.

```sh
p=research/work-items/RE-004-fees-time-writers
bash "$p/build.sh"
python3 "$p/census.py" > work/fees-time/compare.log
diff -u "$p/offline.log" work/fees-time/compare.log
bash "$p/test.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write to census.py to regenerate census.json and bodies.bin.
