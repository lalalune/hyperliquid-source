# RE-001 #3906 · Which insertion does the selected-key fold call?

Foundation utilities, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting base `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`. The shared checkout
advanced to `c46f43fc0e5afb0a7209083e0039c82aabd73194` at replay.
All deliverables are in this directory. Independent MIT probe with the MIT
allocator boundary from [the key collector](../RE-001-i3906-btree-key-collector/probe.rs).
Rust sysroot code retains its upstream terms.

## Evidence

The [row projection](../RE-001-i3906-btree-key-collector/row-project-44dcd90/)
left the selected-key collector open. The seed catalogue is empty. Checking
the main registry and its shards against the five FDEs below found three
existing windows. The [fold record](../RE-011-i3922-evm-rpc-server-macro/records.json)
at index 103 marks its hashbrown insertion at +75 **differs**.
[Insertion](../RE-002-node115-alloc-p03-drop-layouts/records.json) and
[vacant entry](../RE-002-node115-hashbrown-collections-edit-link/linked-comparison.json)
had separate comparisons. This packet resolves the differing edge with one
Rust build spanning all three. It adds no registered bytes.

ELF VAs, half-open intervals. The verifier checks the indexed FDE, CIE
encoding and actual PC range and disassembles from each start. At
`0x44dcef1` the projection calls `0x457c740`. That collector loads the release
slot at `0x457c7e8`, scales the batch length by 32, constructs the iterator
and calls the fold at `0x457c85b`. Its unwind call is at `0x457c90d`.
[Raw records](records.json) include the focused xrefs, FDE bytes, object
symbols, target and compiler hex, disassembly and all differences.

| Whole target FDE | Rust interpretation | Raw equal | Four-byte relocation offsets, decimal |
| --- | --- | ---: | --- |
| 0x3d3a190..0x3d3a231 | Vec owning iterator fold | 145/161 | 75, 108, 149, 157 |
| 0x3900ef0..0x3901069 | BTreeMap::insert | 369/377 | 197, 336 |
| 0x3706460..0x370657d | VacantEntry::insert_entry | 261/285 | 86, 120, 256, 263, 270, 281 |

## Implementation and comparison

[probe.rs](probe.rs) extends a unit-valued tree with pairs of an ordered
word and 20 bytes. Negative-sign words are inverted and other words have
the sign bit set before unsigned comparison. Ties compare 20 bytes via
the memcmp import at `0x64dfb50`. The float and address interpretations
are layout hypotheses. Function pointers keep both insertion methods
addressable. The wrapper and pointer exports receive no comparison credit.

The wrapper's compiler relocation identifies the iterator symbol. Its
PLT32 field +75 names the exact insertion symbol from another codegen
unit. Searching all of .text by the first 64 unrelocated insertion bytes
and comparing the entire symbol outside its two fields yields **only
0x3900ef0**, independently of the incoming displacement. S + A − P with
A = −4 predicts `11 6d bc ff` after E8 at `0x3d3a1da`. The collector
supplies both release references via `0x64df4a0` and the unwind PLT
destination `0x63f0a50`. With these bindings the fold matches **161/161**
without masks. The next PLT32 at `0x390103f` names the same-build vacant
entry and reaches its qualified body. That second address is observed,
with no uniqueness claim.

Two clean builds agree. Across three bodies 775/823 bytes equal directly,
all 775 outside the 12 recorded fields. Zero raw-equal, three qualified
only, zero unmatched. A 19-byte suffix preserves the whole unplaced fold
but fails insertion at +183, the length immediate at `0x3900fa6`.
Four individual low-bit flips across the call field pass masking and fail
the destination check. A single-unit exploratory build emitted a 174-byte
fold and failed the 161-byte extent. No truncation was used.

## Reproduce

From the repository root on Linux x86-64 with the installed pinned Rust
toolchain, GNU readelf, Python and Capstone. [Validation log](validation.log)
records versions, flags, digest and results. Object-only rustc invocations
run sequentially. Eight codegen units describe compiler partitioning.
No Cargo graph, linking, captured execution or network. Temporary objects
stay under work/i3906-pair-a/. The verifier reuses the repository ELF
object reader and byte comparator. Their hashes are in the records.

```sh
p=research/work-items/RE-001-node115-i3906-pair-a
sha256sum artifacts/node/115/hl-node
LC_ALL=C python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Static call binding only. The allocator slot has relative addend
`0x635de30`. Its implementation, deeper helper and data references,
exception tables, nominal types and whole-node identity remain open.
The enclosing collector has no full compiler comparison here. Registry,
progress gates and shared files are unchanged by this packet. Repository
make checks are coordinated separately. No hosted PR check or submission.
Next compare the complete collector including the batch producer call at
`0x457c7b3` and both cleanup branches.
