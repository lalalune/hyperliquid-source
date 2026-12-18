# RE-010 #3920 · Outcome template role and side names

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. One first-party writer and one
vendored helper. No gate request.

## Observations

The [scope split](../RE-007-node115-dex-registry-scope-split/) classified
0x44be0a0 by a serde_json panic location. The [callee audit](../RE-005-node115-reuse-callee-audit/)
found the role call at field offset 207 diverged between two parents.
In the 561-byte OutcomeTemplateMeta writer 0x44b9c50 the call at 0x44b9d1e
is e8 7d 43 00 00. It reaches the 460-byte function below. The action-wire
role at 0x2906f90 occupies 582 bytes and is excluded.

| ELF interval | FDE | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x44be0a0..0x44be26c | 0xebff94 | 401/460 | 396/396 |
| 0x466da10..0x466deea | 0xef1260 | 1143/1242 | 1138/1138 |

Both have CIE 0xca6ed8 and no LSDA. The first word at the role pointer
distinguishes three paths. Nonnegative words select standaloneOutcome,
the high bit alone selects question, and the other valid case selects
questionOutcome. The unit path writes quotes around question. Both object
paths call 0x43ce100. Result tag 2 returns the error word and tag 1
on the field path reaches the panic using ser.rs line 747 column 42.
The standalone path passes the original pointer to 0x466da10 for
sideNames. The parent path passes pointer +8 to 0x4647370. A nonzero
field result propagates before the shared end at 0x45016b0.

The side writer calls 0x4713ba0 for the key and 0x46708b0 twice
for the two string contents (rel32 fields +321 and +563). The pretty
formatter increments and decrements indentation with checked arithmetic.
The caller, all five strings, variant decisions and complete compiled
Serialize method support attributing the role writer to the registry.
The pair helper is a SerializeMap specialization and receives dependency
credit only. Nominal newtype names and the original module graph remain
unknown.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3 and
pyelftools 0.33. From the repository root run

~~~sh
p=research/work-items/RE-010-dex-role
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-role.log
cmp "$p/offline.log" work/dex-role.log
objdump -d -Mintel --start-address=0x44be0a0 --stop-address=0x44be26c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x466da10 --stop-address=0x466deea artifacts/node/115/hl-node
~~~

The [driver](census.py) uses the MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
at 99ca2fd252, tree 57e91ce9b22f80b660fb485142bc06f693b09b9b.
It replaces the library root in a temporary copy with [role.rs](role.rs)
and selects the repository's serde_json 1.0.152 with a vendor path
remap. The sibling fields and display consumer exercise shared methods.
No sibling type identity is claimed. Cargo uses the adapted lock offline,
five jobs, checked release arithmetic, ThinLTO, 24 library units, v0,
save-temps and import limit 100. No captured or built executable ran.
Two separate builds reproduced [unplaced code](bodies.bin),
[comparison records](census.json) and [output](offline.log). Only numeric
LLVM suffixes in the report are canonicalized after symbol resolution.

## Controls and limits

* Import limit 70 in the exploratory probe left an extra stack copy
  before the variant end and produced 466 bytes. Two plain String
  elements yielded a 662-byte entry helper. Neither qualifies.
* In a temporary copy, insert `#[serde(rename = "sideNAMES")]` before
  the side_names field. The writer still gives 401 raw and 396 outside.
  The comparison rejects the changed bytes at 0x7d15ef.
* The driver rejects an incoming call displacement mutation, an entry
  opcode mutation per window and each single RELA omission. Each of the
  42 four-byte fields can change without failing masking alone. All such
  one-bit changes fail comparison to the placed code.
* Across eight full bodies the driver checks 97 ELF PC32, PLT32 and
  GOTPCREL fields, CIE and FDE instructions, 17 constants including
  both escape tables, six RELATIVE slots and the memcpy import. Only
  the two rows above are new. No vtable operands observed. Placements
  use observed destinations, so independent link layout remains open.
  Transitive allocation, panic and libc behavior remain outside this
  replay. Next resolve the analogous nested pair writers reached from
  RegisterQuestion at 0x2909480 and 0x44bfe10.
