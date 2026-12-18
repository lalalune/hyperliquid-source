# RE-001 #3929 · Account predicate shared by two refusal paths

ABCI, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. One S3 residual with empty attribution. Static only.

## Evidence

The [account scan](../RE-009-abci-account-scan/) excluded 0x2c6f7c0
because its tree edge goes to 0x2390650. Here the caller checks and
tree iterator are verified at this placement. ELF VAs, exclusive ends.

| Caller | Call | Test AL | Nonzero store | Zero skips to |
| --- | --- | --- | --- | --- |
| 0x2a1dd50 | 0x2a1e1f5 | 0x2a1e1ff | 0x15c at RBX+16 | 0x2a1e20e |
| 0x2d3cc30 | 0x2d3d03e | 0x2d3d043 | 0x81 at R14 | 0x2d3d052 |

The first path reloads RBX between call and test. The second stores
the same 0x81 word observed at the ABCI prechecks calling 0x55ffa50.
[comparison.json](comparison.json) retains both instruction spans.
The common predicate reads the map at +0x398, scans both deque spans
with pair stride 168 or uses the BTreeMap iterator, and compares the
20 address bytes at +112 in the 160-byte value. It returns a boolean.
The two store sites show why a single refusal code cannot be inferred
from this function. The ABCI allocation follows the enclosing state
predicate already measured at 0x55ffa50. The quote account interpretation
remains an inference. Neither key identity nor the error enum names are
established by this scan.

## Implementation and comparison

Two builds of the unchanged MIT RE-009 up.rs and scan.rs with rustc
1.95.0, edition 2024, -O, overflow checks, ThinLTO, one CGU, PIE and
LLVM inline threshold 150 agree. The complete member STT_FUNC matches
0x2c6f7c0..0x2c6f9f5 in 561/565 raw bytes, 561/561 outside the sole
PLT32 field at +0x194, addend -4. The call at 0x2c6f953 binds to
0x2390650. The already registered 552-byte helper matches 536/552 raw
and 536/536 outside two PC32 and two GOTPCREL fields. Locations at
0x642fbc0 and 0x642e318 give btree/navigate.rs 534:47 and 161:36.
Both unwrap calls use 0x64df830 resolving to 0x1680c10. All placed
bytes agree. Unwind records agree after binding the helper personality.
The predicate has no LSDA. No vtable reference is visible.

Flipping a bit per byte or shortening or extending either extent fails.
Redirecting the call to 0x513f720 survives masking and fails placement.
Removing the iterator inline hint leaves 386/561 matching outside fields.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12 and Capstone 5.
Only the independent tests run. They cover empty, wrapped and multi-level
inputs with hits and misses.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-residual-account-predicate
bash research/work-items/RE-009-abci-account-scan/test.sh
taskset -c 0-3 python3 "$p/check.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `taskset -c 0-3 python3 "$p/check.py" --register` and
`make catalogue`.

## Results and limitations

One relocation-qualified predicate, zero raw-identical, zero unmatched.
No additional helper credit. The enclosing actions, full state layout,
panic implementation and linked identity remain open. No gate change.
Next trace the two destination words to their respective error encoders.
