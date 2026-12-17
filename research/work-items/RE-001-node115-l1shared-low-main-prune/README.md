# RE-001 #3914 · Primary-agent pruning and removal set

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6cf2b21539`. The l1-shared window covers the complete 1,265-byte
FDE at 0x3d97a90..0x3d97f81. Only independently authored Rust runs.
The target ELF is read statically.

## Observations

Maintenance at 0x3be8018 calls 0x3ed36d0. Its call at 0x3ed36f0 enters
the primary pass. Both scan loops access 64-byte buckets with the optional
timestamp at +0, agent address at +12 and owner at +40. An owner lookup
miss selects removal even for an absent timestamp. With an owner present,
a zero date word survives. A signed date comparison and unsigned seconds
and fractional comparisons remove only earlier timestamps. The first
loop finds the first hole. The second copies survivors into holes in order.
A tree lookup compares 20 bytes and inserts on a miss.

These observations agree with the [maintenance dossier](../RE-001-node115-agent-erase-source/agent-sweep/README.md).
The compiled Vec::retain_mut contains the inlined primary-agent closure,
including the expiry comparison and BTreeSet operations. As in the
[agent-link pass](../RE-010-node115-agent-link-collect/README.md), this is
attributed to l1-shared. No separate credit for generic Vec code.

## Reconstruction

The probe models the owner collection as IndexSet and the rows as IndexMap.
A predicate closure captures the two context references. It checks owner
absence first. On a hit, `agent.until?` returns early for a missing
timestamp. The comparison yields a boolean and `then_some(agent.address)`
passes the address to the outer retain closure. This reproduces the load
of the timestamp after the lookup and the two copies around the decision.
The earlier experiment using `is_some_and` plus an explicit if/else to
construct the Option produced 1,115 bytes. Moving `then_some` into an
`and_then` on the timestamp produced 1,293. These source choices and the
eight codegen units are inferences. The harness uses vendored indexmap
2.7.1, chrono 0.4.38 and tikv-jemallocator 0.6.0 with Rust 2021, opt-level
3, ThinLTO and overflow checks.

## Verification

The two clean offline builds must have identical linked .text and matching
records. All 1,233 non-relocation bytes match. The only excluded bytes are
eight four-byte displacements with addend -4 from .rela.text. The target
instruction forms and resolved destinations are checked separately.
Both raw bodies and all difference offsets are retained in records.json.

| Offsets | Kind | Evidence |
| --- | --- | --- |
| 156, 763 | PLT32 | IndexMap::get_index_of in the probe, 0x4716520 on #115, the same owner query called from 0x3d97443 and 0x3da7d83 |
| 305, 986 | GOTPCREL | memcmp through a load into rbx then an indirect call in the first loop and a memory call in the second, slot 0x64dfb50 |
| 532, 683 | PLT32 | VacantEntry::insert_entry, 0x370e9c0, same 83-byte prefix through the entry and key loads |
| 1238 | GOTPCREL | memmove at slot 0x64df568 for unwind compaction |
| 1261 | PLT32 | _Unwind_Resume through 0x63f0a50 and slot 0x64ee178 |

Dynamic imports require the named undefined symbol and GLOB_DAT or a
PLT jump to JUMP_SLOT on both sides. The owner query is checked at the
call boundary using the prior two lower-half sites. Helper body identity,
transitive relocations, unwind data and whole-component identity remain
open. No gate change. The adjacent extra-agent closure remains unresolved.

## Offline replay

From the repository root with rustc 1.95.0

```sh
p=research/work-items/RE-001-node115-l1shared-low-main-prune
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p test_l1shared_low_main_prune_115.py -v
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/main-prune-tests" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier reuses the nonce sweep packet's ELF reader. Use `--write`
to refresh the compiled body and record. Controls flip one bit per byte
on each side and change each relocation kind. Tests also substitute a
different import, corrupt a PLT jump and redirect an owner lookup while
changing the associated record. The Rust tests cover all 64 owner subsets
of six rows, repeated removed addresses, one-nanosecond boundaries,
equality, missing expiry, stable ordering, idempotence and a 256-row case
with a negative year and multiple tree nodes.
