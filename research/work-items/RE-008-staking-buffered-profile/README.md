# RE-008 #3928 · Buffered CValidatorProfile readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f8fdf917c3. Static ELF VAs, ends exclusive. Which records do
the two open readers in the [staking inventory](../RE-001-node115-staking-map-closure/members.tsv)
decode, and which error type distinguishes them?

## Evidence

| Incoming E8 sites | FDE interval | FDE / LSDA | Error type inferred from build |
|---|---|---|---|
| 0x21228a3, 0x2122905 | 0x2012290..0x2013b47 | 0x10cfbf4 / 0x1ead7c | serde_json |
| 0x21263f0, 0x212645b | 0x20ac350..0x20ae159 | 0x10d27ec / 0x1f16d8 | rmp_serde |

Each caller (0x2122870, 0x21263b0) routes both a boxed payload and
a direct value to the same function. Both readers use the descriptor
0x642b888 pointing at the 40 bytes “struct CValidatorProfile with 6
elements” at 0x5e6e03. The Expected table at 0x6427a28 names the
same struct through 0x27732b0. Each body references node_ip, name,
description, delegations_disabled, commission_bps and signer. Both
use the same panic Locations in serde/src/private/de.rs at 1716:31
and 1641:21. The three relative tables have 15, 17 and 7 entries.
The verifier checks all 39 destinations in each body against object
label relocations.

| Object symbol fragment | JSON destination | MessagePack destination |
|---|---|---|
| visit_str for field | 0x21d5080 | 0x21d4f80 |
| NodeIp | 0x1ffd130 | 0x1ff1fc0 |
| CSigner | 0x21224d0 | 0x211f110 |
| invalid_length | 0x2cf1300 | 0x17fbb40 |

Each of the first three rows has two call sites per body. There are
five invalid_length calls per body. The model supplies false and
10,000 for the two defaulted fields. The latter immediate occurs at
0x2012c73, 0x201340d, 0x20acccf, 0x20acd24 and 0x20ad7cb.
These are buffered serde ContentDeserializer specializations.
The error types do not establish which input supplied the content.

## Implementation and comparison

The probe retains monomorphizations of the independent
[decoder model](../RE-008-alt-state-type-decoders/harness/state/).
Dropping the separate CSigner and Address references changes the JSON
body from 6327 to 6619 bytes. The MessagePack body remains identical.
This isolates a code generation dependency. No original crate graph
or production ThinLTO settings are assumed.

| Start | Bytes | Equal raw | Equal outside fields | Other masked hits excluded |
|---|---:|---:|---:|---|
| 0x2012290 | 6327 | 5896 | 5843/5843 | 0x3a5c4e0 |
| 0x20ac350 | 7689 | 7241 | 7205/7205 | 0x39cf110, 0x56d4d90 |

Two clean builds agree on whole STT_FUNCs, object references and
unwind checks. census.json records the original calls, all operand
offsets, symbols, addends, decoded destinations, data and helper results,
and the full JSON negative control. bodies.bin stores unlinked code.
Only four-byte PC32, PLT32 and GOTPCREL fields are masked. Each body
has 121 fields, with addends -4 except 56 and 124 for table subarrays.
Reapplying observed destinations reproduces both bodies. This tests
consistency with the captured layout and does not independently
predict addresses. Redirecting the signer edge to NodeIp survives
masking and fails placement. The check rejects one-byte shifts,
truncation, each omitted mask and one-bit mutations at every placed
byte. CIE after personality placement, 63 CFI bytes per reader and
196 and 176 LSDA bytes respectively agree.

Of 20 distinct object-backed helpers per reader, 19 agree outside
their own fields. The string paths differ at 0x200df20 (464 vs 401)
and 0x200e0c0 (295 vs 296). The Expected tables and their pointers
are checked, with three in-lane methods compared. The methods at
0x5c4f180 and 0x5c4ef80 are pointer observations only. External calls,
recursive helper placement, runtime behavior and whole-component
identity remain open. Register two vendored-crates windows under
staking, following the precedent of 0x1f0c9c0. No first-party, helper
or additional copy credit. No gate change.

## Reproduce

From repository root on Linux x86-64 with rustc and Cargo 1.95.0,
LLVM 22.1.2, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Fresh
output directories, locked offline release profile, overflow checks,
ThinLTO import limit 70, v0 symbols, saved objects and no final link.
The serde vendor path is remapped to match the Location strings.
No captured program or probe runs.

~~~sh
p=research/work-items/RE-008-staking-buffered-profile
bash "$p/build.sh" p28c
bash "$p/build.sh" p28d
bash "$p/build.sh" p28e control
python3 -B "$p/verify.py" work/json5/p28{c,d,e} >work/profile28.log
cmp "$p/offline.log" work/profile28.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2012290 --stop-address=0x2013b47 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x20ac350 --stop-address=0x20ae159 artifacts/node/115/hl-node
~~~

Regenerate with --write on the Python command, then
`python3 -B "$p/register.py"` and `make catalogue`.
Next compare StringVisitor inlining with more buffered string users.
