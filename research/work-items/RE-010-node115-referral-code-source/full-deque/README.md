# RE-010 #3924 · Growth before paired referral writes

Action-dispatch, Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 41190e80a085417b2592232f0f53255cd5078801 rejected full allocated
deques as NeedsGrowthOrTree. before.log records the first failed success
assertion with this replay on base (PID omitted). The independent Rust
src/node115-referral-code/index/insert.rs now grows either full allocated
ring before applying the existing insert.

## Evidence

offline.log records readelf FDEs, ELF VAs, bytes, and relocation targets.
The full branches at 0x4548984 and 0x45479c4 reach VecDeque growth via
0x64eaca0 and 0x64eac30. Complete bodies 0x455f3e0..0x455f470 and
0x455f6f0..0x455f794 invoke 0x43bc210..0x43bc274 and 0x43bc3d0..0x43bc434.
Both select max(4,2*capacity), alignment 8, strides 104 and 48.
On successful return from 0x43bd550 they store pointer and capacity.
For full positive rings the added space always fits the wrapped low
segment. SETBE selects moving the high segment to the new end by
memmove on shorter or equal length, storing a new head. Otherwise
memcpy appends the low segment. Head zero skips movement. See
deque-registration for caller and subsequent insert branches.

## Reproduce from repository root

Python 3.12.3, GNU readelf, Capstone and rustc versions in offline.log.
Sibling volume-deque helper compiles Rust with --edition=2021 -O.

~~~sh
r=research/work-items/RE-010-node115-referral-code-source
python3 $r/full-deque/replay.py | sed 's/ *$//' | diff - $r/full-deque/offline.log
python3 $r/deque-registration/replay.py | diff - $r/deque-registration/offline.log
cargo test --offline --locked --quiet --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c $r/full-deque/MANIFEST.sha256
sha256sum -c $r/deque-registration/MANIFEST.sha256
~~~

## Results and limitations

846/846 paired growth snapshots matched independent logical insertion
overlaid on previous storage, including both headers and string copies.
Every head and position through capacity 9 and selected heads at 31,
32 and 63. All 260 conversion exits preserved state at 64. All 48
instruction mutations detected. Prior spare replay unchanged before
refreshing its live source digest. 15 Rust tests passed (tests.log).

Stable allocation IDs model successful resize. Newly exposed storage
is zero-filled in the fixture only. No claim about allocator addresses,
uninitialized bytes, failure handling, tree conversion, binary identity,
normalization, or complete handler coverage. Growth dependency windows
already registered. No gate or placement requested. Next handle two
initial zero-capacity headers sharing a dangling pointer.
