# RE-015 #3909 duration ring field writes

Global configuration • Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5d41e4e62a245c5e1556f195ff15a67741c88cb7. Independent MIT Rust in
src/node115-spot-mark-codec, unchanged Cargo.lock, no dependencies.

## Evidence

Change types: non-ui

Proof of change: the prior codec wrote one entry. DurationField::append_ring
writes an entire field from initialized physical slots. ELF VAs below are hex.
Selected field FDEs 0x25d5e70..0x25d63b1 and 0x2e49310..0x2e494aa reach
0x22096a0..0x22099df, whose direct writer is 0x25e7c10..0x25e7d33.
offline.log records six complete FDE disassemblies with bytes, file offsets,
ends and SHA-256. duration-owners establishes the two incoming roles.
At 25d5e91 the +90 length feeds the 25d6191 omission check. At 25d6209
the +80 base and +88 head join +78 capacity. At 2e4935c the analogous
layout starts at zero. Zero length at 2e49393 produces two empty spans,
still reaching 22096a0. Exclude INT64_MIN backing (alternate iterator).
For canonical heads below capacity the unsigned comparisons split at
capacity, and scale each index by 3 then 16. Empty capacity uses head zero.

Tag 2 at 22096ba sums both pointer differences after shifting four and
multiplying by 3's inverse modulo 2^64. For u32 lengths, 2209749 calls
25e7c10. SETB XOR DD selects DC below 65536, overridden by 90 below 16.
25eab93 masks four bits and ORs 90. ROL at 25e7c6d and BSWAP at 25e7c8c
give big-endian lengths. At 220984d the exhausted span takes the second
pair, leaving the old empty pair in its place. 2209879 advances 48,
2209885 supplies value at +16 and 220981b calls 2288020. The sentinel
at 227e1d4 skips the buffered header. Named mode includes the field name
and named values. The enclosing map or array remains with the caller.

## Reproduce

From root with work/ available, Python 3.12.3, Capstone 5.0.7 detail mode,
rustc 1.95.0 --edition=2021 -O for the standalone probe.

```sh
d=research/work-items/RE-015-spot-mark-callers-115
for f in duration-owners duration-wire duration-ring; do
  python3 -B "$d/$f/replay.py" | cmp - "$d/$f/offline.log" || exit 1
done
(cd "$d/duration-ring" && sha256sum -c MANIFEST.sha256)
(cd src/node115-spot-mark-codec && cargo fmt --check && cargo test --locked --offline && cargo clippy --offline --locked --all-targets -- -D warnings)
```

Runtime logs: checks.log and offline.log. Only independent Rust runs.
The static comparison takes field names, stride, inverse and marker
selection from instructions, models two spans and uses duration-wire's
nativePx nil-time entry form with physical index as binary64 payload.
Synthetic repeated keys distinguish order by value, without asserting
collection uniqueness. No masks.

Test results: 980/980 comparisons covering every canonical head and length
through capacity eight plus full rings starting at the final slot for
15,16,65535,65536 in both modes and fields. 24,264,951 compared bytes
include one local presence byte per case. Every midpoint flip differed.
Nine tests passed. Invalid bounds, overflow rejection and rollback are
local safeguards. No native errors, allocation, >u32 buffering, raw
invalid states, compiled identity, registration or gate claimed.
Next resolve alternate storage at 238a6a0.
