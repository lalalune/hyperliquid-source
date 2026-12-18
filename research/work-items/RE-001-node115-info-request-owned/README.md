# RE-001 #3929 · Two more info-api members and three Boolean omission guards

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. End addresses are exclusive.
No execution of captured artifacts or probes.

## Comparison

| Function | Start | End | Raw equal | Outside relocation fields | Fields |
|---|---|---|---:|---:|---:|
| Request clone | 0x2ecf9d0 | 0x2ecfd0f | 763/831 | 763/763 | 17 |
| Request to JSON Value | 0x273bf30 | 0x273ebc0 | 9925/11408 | 9864/9864 | 386 |
| Existing nested FileSnapshot request control | 0x273f3b0 | 0x273f65a | 597/682 | 594/594 | 22 |

Two fresh builds of [request.rs](request.rs) reproduce the same compiler
objects. [bodies.bin](bodies.bin) retains the first two unlinked sections.
[records.json](records.json) preserves target bytes, raw metrics, fields,
bindings, guards, tables, unwind records and a negative build. No raw
equality or original source identity is claimed.

## Why these belong to info-api

The [seven-component inventory](../RE-001-node115-evm-pool-insert/)
found both FDEs outside its 534 info-api members. Their sole observed
function referrer is the registered [request handler](../RE-015-node115-info-api-identity-batch-10/)
0x2e3ed10..0x2e414d3. At 0x2e3fb42 it clones from +0x428 via slot
0x64e8918 into RSP+0x100. At 0x2e3fb58 it passes this copy to 0x273bf30
and the result buffer at RSP+0x908. It drops the copy through
0x26b1890 at 0x2e3fb65.

Both complete functions now reproduce from the same owned 55-variant
request enum. Each switch covers all 55 entries. The signed offsets at
0x640ac0 reach 30 distinct clone destinations. The table at 0x5f45d0
reaches 55 distinct serialization destinations. Each entry matches the
compiler's section-relative branch and lands on an instruction boundary.
The indirect jumps at 0x2ecfa0a and 0x273bf6d are thereby accounted for
on valid discriminants. The clone includes 14 calls through 0x64df710
to the String clone at 0x141e750. The serializer matches every tag,
field name and writer site of the [earlier extraction](../RE-005-info-request-value-115/).
The nested serializer has a separate incoming call at 0x26eb6a6 from
the FileSnapshot field writer. Its prior registration stands.

The first-party assignment rests on the request-specific variant
logic, complete compiled comparisons and common handler. Generic map
and field writers stay separate. Apply the two rows at inventory.changes
in records.json to the pinned [members.tsv](../RE-001-node115-evm-pool-insert/members.tsv).
Each has a unique raw body among same-length FDEs. This yields 536
proposed info-api members (99 raw, 437 relocation-qualified) and 3618
across seven components (996 raw, 2461 relocation-qualified, 2 context,
7 extent misses, 152 open). This delta uses the same frozen catalogue.
Other unassigned referrers and dependency closure remain unresolved.
No gate change or final denominator request.

## Correction to earlier field-presence inference

The earlier RE-005 packet correctly records the writer sites. Its
statement that ordinary Boolean fields are always present conflicts
with these branches on the normal map creation and field success path.

| Variant | Field | Byte loaded into EBP | Test | Jump if zero | Writer call on true |
|---|---|---|---|---|---|
| spotMeta | includeDebugDetails | +8 | 0x273cce3 | 0x273cce6 | 0x273cd02 |
| settledOutcome | only_use_db | +16 | 0x273ca3e | 0x273ca41 | 0x273ca5d |
| settledQuestion | only_use_db | +16 | 0x273cc10 | 0x273cc13 | 0x273cc2f |

At each arm entry the comparison with 1 and subtract-with-borrow
reduce the advertised map length by one when false. The zero branch
goes straight to 0x273e808 and then the end-map call at 0x273e857.
The nonzero path calls 0x26ec100. A control omitting only these three
skip predicates emits 11,340 bytes versus 11,408. Clone and nested
serializer bytes stay unchanged. Earlier fixtures, evidence and the
logical implementation are preserved. These observations cover this
native conversion only. Subsequent HTTP encoding remains separate.

## Normalization and limits

Masks cover only four-byte compiler PC32, PLT32 and GOTPCREL fields.
The verifier checks all 163 literal references in the main serializer
using the symbol value and addend, including pooled strings. It checks
108 tag and field writer calls, the two jump tables, GOT destinations,
the unwind stub, and a one-to-one mapping from 17 call symbols to
destinations across the three functions. It rejects truncation, shifted
starts and a one-bit change at each instruction start and each operand
byte covered by a relocation. The three LSDAs match exactly. CIE and
FDE comparisons exclude pointer fields. The clone target FDE also has
four extra trailing DW_CFA_nop bytes, retained in the raw comparison.

Text wrappers, usize for settled identifiers and u64 for tokens are
layout inferences. The actual source names and aliases are unknown.
Writer and cleanup comparisons in helpers are separate negative results
for this build. In particular 0x26eb830, 0x26ebe80 and 0x26ec100
measure 548, 603 and 419 against 559, 631 and 429. No transitive credit
for map internals, allocator, formatter, panic paths or whole-ELF linkage.

## Replay

From the repository root on Linux x86-64 with Rust 1.95.0, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and binutils 2.42.
The build uses the batch-10 locked harness for serde and serde_json,
with preserve_order and raw_value. Its vendored http crate requires
the existing batch-10 lint cap. Rust 2024, ThinLTO, 16 codegen units,
opt-level 3, overflow checks enabled. The probe is never run.

~~~sh
p=research/work-items/RE-001-node115-info-request-owned
bash "$p/build.sh"
python3 -B "$p/replay_request.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_info_request_timing_115.py tests/test_info_api_request_enum_drop_115.py
make verify catalogue-check reproduce
~~~

Use `--cache` only after a fresh graph scan. Regenerate via `--write`,
then `--register` and `make catalogue`.
