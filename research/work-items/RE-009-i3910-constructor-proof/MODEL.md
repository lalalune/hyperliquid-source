# Two owner crates, one generic router

Target Linux x86-64 node #115 only.
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The old experiment emitted one compiler unit with all six router symbols.
Here, take the two independently established DbKind formatter, hub Location,
prefix and Once displacements as *evidence of two ownership groups*.
The EVM-state triple and archive triple must live in distinct modules.
Generate one db::db_hub generic API, consumed by separate independently
compiled Rust library crates for archive and EVM state. Retain role labels
through ordinary exported Rust static references, never custom sections.
The archive client uses the actual two-field EvmTxLookup type declaration,
the unit-key u64 index and the typed block witness. The state client uses
the prior typed state witnesses. No EVM supplier should depend on an archive
constructor. The client compiler inputs contain no target addresses.

Build the corresponding clients in a shared final ThinLTO application.
Test matched LLVM object bodies, section order, relocations, runtime-independent
witnesses and full caller shape. Require 1056 bytes each, the blocks router
at the position selected by the independent EvmBlocks call, and the three
known EVM roles with their observed ordering. The state group and archive
group must end in separate object files. Test stability under independent
build roots. V0 is a counterfactual control, as are the coherent direct
private-module version and a reversed link-root order. Do not select
a metadata salt, declaration order or type name by observation of the
constructor. A model that fails a disjoint constraint resolves nothing.
If isolated witnesses are consistent with either permutation the result is
ambiguity. The low/high roles named in published evidence are retrospective.

Independently survey absolute and PC-relative data, executable references
and relocation memory with the whole 326-byte caller excluded. Distinguish
unwind indexing and sibling code references from evidence of type ownership.
Exercise EVM and blocks as surviving positives and check both permutations
against the observable projections before exposing any constructor byte.
