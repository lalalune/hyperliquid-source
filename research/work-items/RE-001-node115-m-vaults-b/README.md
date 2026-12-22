# RE-001 #3925 • Vault expectation tables on Linux x86-64 node #115

Can a linked Rust reconstruction account for each complete single-method
table pointing to the 30 vault-owned expectation methods in fp-vaults.json?

Reviewed main fb70a31a1abb64d7b659372828a5ff54f225d06f. The local
RE-001-node115-vault-value-transfer packet links lalalune/hyperliquid-source
issue 3925. RE-001-i3925-vaults-relocations identifies its acceptance scope.
The technical gap is valid. Vaults stands at 3/4 gates and none of these
47 objects intersects the 17,078 inline and shard data rows checked.
Live issue status and authorship were unavailable offline.

## Replay

From the repository root with the supplied work/index/node-115-fde.tsv,
Python 3.12.3, pyelftools 0.32 and rustc 1.95.0 (59807616e).
The only captured input is artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

```sh
bash research/work-items/RE-001-node115-m-vaults-b/replay.sh
```

The script contains the exact object and cdylib build and comparison commands.
It reads both ELFs statically and compares regenerated outputs under work/.
The default non-LTO probe left Formatter::write_str out of line (21 bytes).
Fat LTO inlines that dispatch and produces the observed 25-byte bodies.
No executable runs from either build. Initial make doctor completed and
make verify authenticated the node and imports before the existing
tools/elf_index.py packet digest failure. No shared files changed.

## Observations

The MIT model uses ten zero-sized Rust visitors coerced to a single-method
trait. From the linked VISITORS slice, follow RELATIVE entries through each
fat pointer to the table and method. Match the compiler's complete 32-byte
input sections and sole R_X86_64_64 edge at +24, then follow the method's
PC32 at +14 (addend -4) to its string. Check the linked method after placing
that displacement. The linked bytes supply tables.bin in target address
order, repeating a source table when several target instances use it.

For #115 the previous packet's placed source supplies each literal VA.
Verify the full literal and re-place the independent method against both
that source and the full indexed target FDE. Exclude 27 action-wire methods
in the same shard. Enumerate .rela.dyn references to the 30 remaining
methods. All 47 tables agree in all 1,504 file bytes, including 376 zero
slot bytes. The remaining 1,128 bytes comprise drop, size and alignment.
The 47 symbol-zero RELATIVE addends resolve to the checked methods.
tools/byte_progress.py compare_data also accepted all 47 candidate rows
in a separate offline check. records.json supplies their relocation lists.

The two consecutive objects at 0x649a9d8 and 0x649a9f8 have identical bytes
but distinguish SubAccountTracker from VoteGlobalVaultModification through
their method edges. Both neighbor directions, a same-description method
from another region, a missing slot, wrong relocation type and alignment
corruption fail for each table. Shifting either the string or its reference
by one fails for all methods. See offline.log for the addresses and raw bytes.

## Inference and limits

Earlier packets placed methods and selected reader references. This adds
whole linked data objects and checks their outgoing references through
the literal. The single-method Expected interpretation follows the source
shape and registered method behavior. The stripped ELF gives no unique
Rust type names or table sizes. Extents are inferred from compiler input
sections and exact relocation layout. Discovery uses target addends and
existing placements, so this does not independently predict linker order
or resolve indistinguishable duplicate tables sharing a method. Incoming
reader coverage, writer dispatch, remaining module data and whole-node
identity stay open. candidates.json is for coordinator review only.
