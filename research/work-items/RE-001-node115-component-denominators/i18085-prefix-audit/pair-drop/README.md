# RE-001 #18085 — Which pair fields survive a cut after the tail jump?

Foundation and action-wire, static Linux x86-64 node #115.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bfe7cb5011337308d363de82ff0e85fcd5870936. Only pair-drop changes.

## Reproduce

From the repository root at that base with this directory present,
Python 3.12.3 with assertions, Capstone 5.0.7.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit/pair-drop
PYTHONPATH=tools python3 "$d/check.py" | diff -u "$d/raw.log" -
PYTHONPATH=tools python3 "$d/../census.py" | diff -u "$d/census.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

The iterator replay checks that each outer call is in the 94-byte
suffix after ret. The two destinations each span 60 bytes by FDE.

| Iterator call VA | Pair entry | Field destination at +7, +26, +41 |
|---|---|---|
| 0x28239bc | 0x27757b0 | 0x2780900 |
| 0x3d6210c | 0x3d54190 | 0x3d59540 |

The 31-byte normal prefix saves the input, calls on offset zero,
then restores the frame and tail-jumps on offset 32. The +7 call
has a landing precisely at the first excluded byte. That suffix
saves RAX, adds 32 to the saved base, calls the same field entry
and passes the saved value to _Unwind_Resume. The +41 call has a
secondary landing at +54 via 0x64df4c0. The +26 tail has no local
landing. The iterator's own +156 call has a landing at +198 through
the same slot. These are target LSDA rows and transfers. Together
they support the two-field interpretation of the 64-byte stride.

## Implementation and comparison

Replayed the existing serde_core 1.0.229 Content tuple candidate
from RE-002-node115-deps-wave-newtypes/bodies.bin offset 445,
rustc 1.95.0. Each full FDE matches 46/60 raw and 40/40 outside
four-byte masks at 8, 27, 42, 50 and 56. Switching the exceptional
call to the sibling field destination passes both masked comparisons
but violates local target identity. Both reject turning the tail jump
into a call or doubling the exceptional field displacement. See raw.log
for complete bytes, comparison hashes and decoded exception tables.

## Results and limitations

Both helpers and all 12 focused inventory tests passed. No build,
source exception-table match, unique symbol identity or runtime claim.

At this base the generated coverage input has SHA-256
1ffe1c0253aa2a8fb05f49b57934f20813b5b9758fb929c79e23ab451ad8f18e
and the registry root b6abdcd0d5bdbde38fefbf3039ebe20e89e5b1413a927de6465f62a3a3b78993.
census.log records 24,137 generated and 24,160 registry exact
matches among 25,908 eligible component intervals. All others
are disjoint in each view. Zero same-start prefixes or overruns.
One generated-only and 77 registry-only tuples prevent treating
these snapshots as interchangeable. The hypothetical cut illustrates
the lost behavior without establishing a live denominator loss.
No registration or gate proposed. Next compare the two 445-byte
field destinations and check their dispatch data for differences.
