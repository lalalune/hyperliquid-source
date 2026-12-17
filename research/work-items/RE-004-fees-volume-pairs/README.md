# RE-004 #3913 · Dates paired with scaled volume in MessagePack bin values

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline ea35af179f0cb414cf807f0c11b51748e16600aa.
The [fees inventory](../RE-004-node115-fees-owner-inventory/) ties these
two functions to volume types by their Expected vtables. What does the
other field represent and when can the volume conversion run?

## Evidence

Change types: non-ui

Test results: Two independent build directories give the same comparisons.
The two 377-byte visitors agree at 672/754 raw bytes and throughout after
binding 22 ELF fields. The comparator rejects every one-bit change in
either target and a swapped volume table. One Rust test checks empty and
nonempty bin values, a regular array and truncation.

Proof of change: [Raw compiler output](bodies.bin), [linked and object
bytes, frames, caller sites, bindings and helper results](census.json).
These are serde_core tuple implementations instantiated on fee types.
Both visitors are already registered in
[the foundation harness](../RE-001-node115-foundation-json-harness-neighbours/)
at f422003633. Its two raw body hashes agree with this build. The additional
evidence here distinguishes the two volume types through their tables and
checks the Date error path and unwind data. No new registration or gate change.

Runtime logs: [Comparison](offline.log), [independent Rust test](tests.log).
Only the reconstructed test runs.

### Observations

All addresses are ELF VAs. The direct E8 scan finds one parent per visitor.
Capstone decodes each site from its parent's FDE start. Indirect callers
are outside this search.

| Target interval | FDE | Caller and site | Tuple table | Element table and method |
| --- | --- | --- | --- | --- |
| [0x47f34d0,0x47f3649) | 0xf04d88 | 0x49cf0f0 at 0x49cf5a7 | 0x6498d88 | 0x649a978 to 0x4d9c9c0 |
| [0x47f3ad0,0x47f3c49) | 0xf04e60 | 0x4a576b0 at 0x4a57b67 | 0x6498e48 | 0x649ad78 to 0x4d9c980 |

The table entries at +24 resolve to methods writing the distinct strings
`struct AddCrossScaledVlm` and `struct ScaledAndRawVlm`. Both tuple
tables resolve to 0x5941c90 writing `a tuple of size 2`. The Date
reader at 0x5618560 takes the first byte and uses 0x64a96f8 with
0x5616d30 writing `tuple struct Date`. All five 32-byte tables agree
before relocation. The verifier follows each object R_X86_64_64 at +24,
checks the dynamic RELATIVE value, then compares all 25 bytes of the
corresponding formatter with its PC32 literal reference bound. This
distinguishes the two specializations despite their identical object code.

At +0x2b the empty path calls 0x47d2d20 with length zero. The path for
a missing second element sets length one and branches to the same call.
At +0x4c the Date reader builds an invalid-type error through 0x4892290.
At +0x56 the visitor checks for success tag 9 before advancing. The
second byte conversion would use the volume Expected table at +0xdd
and the same error formatter. Both overflow branches use the Location
at 0x649cef8. The source and target agree on de/value.rs line 1096
column 17, with different build paths and path lengths.

### Inference and comparison

The [Rust probe](pair.rs) specializes the serde_core tuple visitor over
rmp-serde's byte-sequence fallback. A nonempty bin fails on the first
element for all 256 first bytes tested at each of lengths 1, 2 and 3
in both readers. Thus the presence of a volume formatter does not imply
that a byte pair encodes a valid volume record. An ordinary MessagePack
array takes another path. The chrono representation, field names and
two u64 fields are layout hypotheses. The observed invalid-type paths
do not establish signedness, units or normal map keys.

[build.sh](build.sh) reuses the [locked fee harness](../RE-004-node115-fee-day-parent-owned-rmp/harness)
with a replacement probe binary in work/. Rust 1.95.0 release, ThinLTO,
opt-level 3, overflow checks on, chrono 0.4.38, serde 1.0.229,
rmp-serde 1.3.0. A simple derive inlined the first error path and gave
480 bytes. Delegating to serde's remote derive out of line gave 377 bytes
but a 106-byte Date helper. Taking the byte decoder's address preserved
the returned pointer and recovered the 114-byte helper.

The two complete STT_FUNC bodies have PC32 at +32/161/221/265/277/367,
PLT32 at +44/77/292 and GOTPCREL at +243/373. All fields are four bytes,
addend -4. The verifier places them from observed destinations and checks
all bytes. The 24-byte CIEs agree. The 72-byte FDEs agree outside
the CIE and initial PC references at +4 and +8. The Date helper agrees
at 97/114 raw and after five bindings. Display at 0x57a6f70 agrees raw
at 16/16. Error::custom at 0x4892290 agrees at 138/154 raw and after four
GOT bindings. The verifier checks six RELATIVE slots across the paths
and the memcpy GLOB_DAT import. It does not reconstruct the slot targets.

The invalid-length helper at 0x47d2d20 initially measured 82 versus 93
bytes. Taking its address also retained its return pointer. The result
matches at 79/93 raw and throughout with four bindings. Its format string
at 0x44a7ff matches the object literal. It uses the same Expected display
method and Error::custom helper as the Date and volume failures.

### Gaps

In the
trial build both any_inner candidates measured 2431 versus 2432 in
the parents. The call ordering differed. Neither parent qualifies in
this experiment. Both already have separate comparisons in serde-family-b.json.
Unwind outside the primary windows, deeper calls, full data placement,
the fees denominator and whole-image identity remain open. Next compare
the parents with the Date newtype call inlined for ordinary arrays.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and the locked Cargo cache, start with a fresh
work/volume-pairs directory.

```sh
p=research/work-items/RE-004-fees-volume-pairs
bash "$p/build.sh"
python3 "$p/census.py" >work/volume-pairs/replay.log
diff -u "$p/offline.log" work/volume-pairs/replay.log
bash "$p/test.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use census.py --write to regenerate census.json and bodies.bin.
