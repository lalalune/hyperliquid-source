# RE-012 #3921 Info API shared role cache row releases

Component info-api. Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 92f5674180b1523b275cd6fcf33de3068dbfdcc8. MIT. Offline.

## Reproduce

Run from repo root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
GNU binutils 2.42 and Rust 1.95.0. The script builds independent
std-only Rust twice with edition 2021, default flags and -O.
Only these synthetic models run. No captured execution or chain data.

```sh
q=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-row-scan
bash "$q/check.sh" | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Runtime logs: offline.log records the readelf FDE, full bytes, decoded
operands, fixture and trace digests, boundary samples and controls.
Test results: both builds matched 65,797/65,797 traces. Base make verify
passed. make catalogue-check reported stale research/catalogue/components.json.
Proof of change: info-api-role-shared-drop treated the entire row call as
one event. info-api-role-row-drop resolved the edge at 0x5a8bed2 and
references but retained a scheduling difference. This packet compares
the contents of that event, including the point of header restoration.

ELF VA 0x4ecece0..0x4ecee4a, text file offset VA minus 4096. The
static oracle extracts operands from the digest-checked body and models
the observed branches. The two pmovmskb sites collect high bits. The
first mask is inverted with NOT and tested as AX. Later masks use XOR
with 0xffff. For nonzero masks tzcnt selects the least live lane and
AND with the predecessor removes it. The group pointer advances by
16 while the backward bucket base retreats by 256. The row load at
0x4eced64 uses displacement -8 after subtracting the lane scaled by 16.
The call at 0x4eced6f passes size 88 and flags zero. The live count
can end scanning before another group load. Reset starts at 0x4eced9e.
The saved mask controls memset length and growth. Header stores end
before the +48 and +56 sentinel loads, with the second release a tail jump.

## Implementation and comparison

scan.rs instead filters individual bytes, drops synthetic boxed nodes
in index order and computes growth by division. Node payload is opaque.
Negative IDs are row pointer slot offsets relative to controls. Positive
IDs are sentinel slot offsets relative to the cache. These identify loads,
not actual addresses. Compare the entire final control image including
a trailing guard, mask, count, growth and ordered event stream.
The two arithmetic failure labels distinguish unchanged and detached
header fields. No panic text or actual allocation failure is simulated.

## Results and limitations

The 65,536 possible first-group occupancy masks use 32 buckets. Another
252 singletons cover each slot at six sizes from 4 to 128. Five sparse
cases exercise consecutive skipped groups and early count termination.
Four more cover mask zero and three overflow inputs. These are synthetic
scan inputs, including partial counts, arbitrary control tails and
arithmetic-only masks. They need not be constructible through the API.
Forcing lane zero live, shortening memset by one and swapping sentinel
order produced 33,017, 65,793 and 65,794 mismatches per build.
The oracle uses explicit transfer rules, without modeling general x86,
allocator internals, invalid memory, or faults during release.
No compiled identity, normalization, registry or gate claim. Next trace
the label owner and auxiliary fields after primary storage release in
the caller at 0x5a8bf27.
