# RE-008 #3926 · Vote quorum to member count on Linux x86-64 #115

Base f9da05f51bbdb6ffc24375b003743eac78660f8a. Static ELF VAs for
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Can separate consumers, dynamic symbols and data predict the displacements
on the second vote rule, including its actual iterator?

## Replay

From repository root with the base checkout and rustc +1.95.0 installed

```sh
p=research/work-items/RE-008-node115-close23-consensus-proof
mkdir -p work
python3 -B "$p/verify.py" >work/close23-consensus.log &&
cmp "$p/offline.log" work/close23-consensus.log &&
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only this packet changes. verify.py builds the repository's
[ABCI predicate](../RE-009-node115-abci-support-count/boundary.rs) with
the prune context for a direct comparison to a different consumer. It runs
only the independently built Rust tests (edition 2024, opt-level 3, overflow
checks, --test, one test thread). offline.log records versions, object flags,
both compiled bodies in hex, ELF RELA, predictions, observations and tests
with elapsed time omitted. MANIFEST.sha256 covers these files and this note.
Two runs agreed. make doctor passed. Before edits make verify stopped at
verify_packets.py on src/node115-agent-erase-state/nonce.rs (digest mismatch).
No repair or full-suite claim.

## Observations

The [registered caller](../RE-008-node115-vote-quorum-variants/README.md)
used stand-ins for both rules. The
[member count](../RE-008-node115-stake-count-gate/member-count-2738a80/README.md)
matched the second rule outside fields but emitted a 381-byte iterator
and different panic metadata. A map/unit wrapper trial also gave 381 bytes
and moved the memcmp field to +0x89. The sum-based build here initially
encoded a 119-byte local accum.rs path. Remapping the sysroot source prefix
to /rustc/ plus rustc's own commit restored the 85-byte path and 204:1
descriptor. The compiled gate's undefined iterator symbol identifies the
534-byte definition in another codegen unit.

| ELF interval | Input | Raw equal | Predicted fields | Remaining differences |
|---|---|---:|---:|---:|
| [0x28aa050,0x28aa36e) | prior harness bodies.bin and records.json | 758/798 | 10 | 0 |
| [0x2738a80,0x2738c7f) | new gate build | 487/511 | 6 | 0 |
| [0x2387b20,0x2387d36) | same build, map Iter::next | 518/534 | 4 | 0 |

The verifier takes caller symbol roles and original -4 addends from the
prior manifest, ignoring its destinations. For the two new comparisons it
reads the object relocations directly. The only initial exclusions are
four bytes per PC32, PLT32 or GOTPCREL. Every excluded integer is then
checked as S + A - P with the direct entry, stub, data address or slot as S.
No text is patched. Full FDE decoding checks internal direct branch boundaries
and operand offsets. This does not prove reachability. The two newly built
frames agree in CIE/CFI and call sites under the repository's personality
mapping for the iterator. All 1,843 single low-bit flips across the three
inputs and three truncations fail the final comparison.

## Placement evidence and inference

* Calls at 0x28b28b9 and 0x28b296e reach the registered consensus caller.
  The collector comes from 0x28addfe and its independent 96-byte row
  registration. The adjacent digest caller supplies the 20-byte set's
  dying_next and drop edges at 0x28aa006 and 0x28aa02c. Repeated symbols
  predict both copies. The first rule uses the unique RELATIVE slot for
  registered ValidatorStakes::has_quorum. Dynamic relocations and the PLT
  identify memcmp and _Unwind_Resume. Registered core bodies anchor unique
  panic slots. This uses prior role assignments, including ext_weigh.
* Three of 56 511-byte FDEs match the fixed bytes. The digest and slow-engine
  calls at 0x28a9f99 and 0x53739f9 select two. **Assuming separate copies
  for these three consumers**, the remaining entry predicts the vote call
  at 0x28aa2b1. This is a tested assignment, not a linker uniqueness theorem.
  The [collector](../RE-008-i3926-consensus-rebuild-key-collector/README.md)
  call at 0x2506b13 selects one of three fixed matches among 75 iterator
  candidates. Shared placement of this iterator is likewise tested.
* Unique .rodata occurrences anchor the 8 and 16 consumed conversion bytes.
  The digest peer's LEA and the separate 0x2387900 FDE's two LEAs select
  the three Location records. Each descriptor, R64 source path and linked
  RELATIVE referent agree. This tests pooling across peers without assuming
  unique descriptors. Symbol names and BTreeSet types remain inferences.

## Scope and registration

Coordinator candidate only for 0x2738a80, SHA-256 of the 511 object bytes
db13d2cea19b330a2c48ef421a51298085dd24a6a18cf60c3c31e4f638c19041,
fields +135,177,406,418,501,507 decimal. Preserve the earlier comparison.
No additional credit for the registered caller, ABCI copy or foundation
iterator. The unmodified module gate is 3/4. At base, 714 implementation
windows cover 305,090 compared bytes (179 raw-equal windows, 23,989 raw
byte differences). Of 850 mapped inventory starts, 509 coincide with
consensus implementation windows, 41 with consensus dependency rows,
226 with other components and 74 have no compared start, including all
16 supplied leads. Another 205 implementation starts lie outside that
inventory. These are start joins only. Bracketed residuals require ownership
proof and these sets provide no complete denominator. The caller is cited
in the inventory, while its second rule is established by the call chain.

The 0x25fbb90 encoder remains 10,646 versus 10,330 bytes. Other caller
dependencies, full data layout, external implementations, caller unwind
identity and whole-module linkage remain open. Next compare the first
stake rule and its own dependencies under the same independent placement
test. No original build configuration or end-to-end node equivalence claimed.
