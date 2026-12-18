# RE-001 #3906 · User maps containing ordered sets

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference d5b0cb6e8f. Can the map arm of the settings reader
be distinguished from its twin, and can the MultiSigTracker JSON map
arm be built with a named value type? Static, no execution of captured
artifacts or probes. Only the two map arms are proposed for registration.

## Observations

ELF virtual addresses, exclusive ends. Each interval is one .text FDE.
The caller instruction is a direct call within the stated caller FDE.
Both visitors reference the 13 bytes at 0x5f7454, "duplicate key".

| Visitor | Caller / site | Raw equal | Outside fields | Fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| 0x27ba2e0–0x27ba873 | 0x1a93c90 / 0x1a93dc5 | 1354/1427 | 1351/1351 | 19 | 64 |
| 0x27c4c60–0x27c5016 | 0x2d7ac80 / 0x2d7aec9 | 881/950 | 878/878 | 18 | 60 |

At 0x27ba304 the first visitor compares the size hint with 21845,
floor of 1 MiB divided by 48. At 0x27ba3be it loads User from 0x45a0ec.
Calls at 0x27ba3c5 and 0x27ba40e reach 0x17bf4a0 and 0x1aea270.
The build also reproduces the [JSON visitor](../RE-001-foundation-kind-json/)
at 0x278ec00 with its prior object body hash and every destination.
Both codecs reference the same compiled symbols and linked operands
for growth (0x64e65b0), construction (0x2da1e80), iteration (0x2443a40),
tree drop (0x2474630) and vector drop (0x277a840).

The value at 0x1aea270 reaches 0x17b7f20, which calls the enum arms at
0x23c41f0 and 0x23c4090. Both reach 0x1c0eab0. Its byte and string
visitors 0x23c6290 and 0x23c65f0 both refer to 0x642f400. All seven
16-byte descriptors, pointer relocations by string contents and lengths
agree with the object, from Perp through AllBoleTokens. The alternate
visitor 0x27bd040 instead calls 0x1c2e340 and constructs with 0x2da7f10.
Seven operand fields differ by destination, including two references
to the same tree drop and a different growth slot resolving to the same
function. No credit for that twin.

The second visitor is reached from the
[MultiSigTracker map reader](../RE-001-foundation-state-maps-2d7ac80/).
Its call at 0x27c4d69 reaches 0x1dbbf90. The latter calls 0x1ee08e0 at
0x1dbc021. The 3996-byte record reader loads authorizedUsers at
0x1ee0f2e and threshold at 0x1ee134b. The constructor at 0x2da74d0
and cleanup at 0x246e3a0 agree by destination with the sequence path
in the earlier packet.

## Interpretation and comparison

[stage.py](stage.py) adds MessagePack reads of the set and outer map
to the independent kind-json model. It retains the existing
agents::MultiSigSigners definition. The rows are consistent with
User to BTreeSet of AbstractionKind and User to a set of users plus
a word-sized threshold. The binary evidence supports these models
without establishing original Rust names or field visibility.

Two builds agree on all examined state objects. At ThinLTO import
limit 60 both visitors match. At 100 they are only 1168 and 707 bytes.
The same symbol for the MessagePack value reader grows from 1993 to
2216 bytes at 100 and matches there. The [log](offline.log) traces
that larger build through the 404-byte enum reader, 348-byte unit
arm, 1769-byte identifier reader and both name visitors. The non-unit
arm at 0x23c41f0 is checked by its call site only. Several generic
unit variant seed symbols resolve to 0x18bf310. Their implementations
remain unverified. The JSON next-value helper and named record reader
both match in the 60 build.

The [checker](census.py) uses actual PC32, PLT32 and GOTPCREL
four-byte fields with addend -4 for both outer comparisons. It checks
each linked operand, relative GOT resolution, resume PLT, CFI stream
and LSDA. It rejects 19,016 individual bit flips, a one-byte shift,
short and extended intervals and eight redirections that pass a
mask-only comparison. The census retains raw difference offsets
and digests. Both bodies are relocation-qualified, neither raw equal.

## Reproduce

From the repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (LLVM 22.1.2), GNU binutils, offline locked Cargo inputs.
Use fresh directories. The script builds each import limit separately
and moves the saved objects out of the build directory between runs.

```sh
set -eu
d=research/work-items/RE-001-foundation-user-sets
for i in a b; do
    taskset -c 0-4 bash "$d/build.sh" "work/user-sets-$i"
done
python3 -B "$d/census.py" work/user-sets-a work/user-sets-b >work/user-sets.log
cmp work/user-sets.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27ba2e0 --stop-address=0x27ba873 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x27c4c60 --stop-address=0x27c5016 artifacts/node/115/hl-node
```

Append --write to the checker to regenerate bodies.bin and census.json.
Registration on the base uses `python3 -B "$d/register.py"` and
`make catalogue`.

## Limits

The two builders are 743 vs 742 and 723 vs 738 bytes. Iterators
0x2443a40 and 0x2447f90 are 675 and 671 vs 938 bytes. These gaps
remain in the selected build. Helper comparisons are supporting
evidence only. Nested Locations and vtables, allocator behavior,
personality and link placement remain open. No gate change. Next
test whether a different consuming iterator context can recover
the 938-byte bodies along with both outer visitors.
