# RE-005 #3912 · Action-wire visitor tables

Can the linked Serde Expected tables for the action-wire visitor census be
reconstructed through their relocated methods and referenced descriptions?

Base bf0aa906413e5f939677e90712503e713629347f. Linux x86-64 node #115 only,
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [project signing packet](../RE-005-node115-twap-order-signing-writer/README.md)
links [lalalune #3912](https://github.com/lalalune/hyperliquid-source/issues/3912)
to action wire and signing. The DATA gap is valid on this base. The
[prior placement study](../RE-010-i3912-action-wire-remaining-relocations/)
supplies the 260 function addresses and description labels in inputs.json.
Its code comparisons do not register these objects. Neither registry contains
any overlapping data window. Live issue state and duplicate issue history
were unavailable offline. The catalogue seed list is empty.

## Evidence

- Change types: non-ui
- Test results: [offline.log](offline.log) records clean rebuild and corruption checks.
- Proof of change: [records.json](records.json) pairs 381 whole tables with linked methods and descriptions. [candidates.json](candidates.json) is a separate proposed data shard. Pin records.json and vtables.bin for integration.
- Runtime logs: Static offline comparison only. No captured executable ran.

## Replay from the repository root

Use Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e), Cargo 1.95.0 (f2d3ce0bd) and the offline Serde cache.

```sh
p=research/work-items/RE-005-node115-m-action-wire-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
# Before registration only, also check both registries and their shards
python3 -B "$p/replay.py" --unregistered
```

build.py copies just Cargo.toml and Cargo.lock from the project
[orderbook probe](../RE-006-i3915-orderbook-expected-vtables/crate/).
Its package name persists. All Rust input here comes from probe.rs and
98 distinct sorted project labels expanded into names.rs. The exact build is

```sh
w=work/m-action-wire-b
cargo +1.95.0 build --release --offline --locked -j2 --manifest-path "$w/Cargo.toml" --target-dir "$w/target"
```

## Observations and inference

Each source unit visitor uses serde_core 1.0.229's blanket Expected
implementation. Locate linked fmt symbols by name and STT_FUNC size,
follow reverse RELA references and pair by the complete literal loaded
by LEA with length in edx. Each target method has a 25-byte .text FDE.
A decoded RIP-relative LEA from an enclosing FDE independently references
each target table. Records use decimal ELF VAs and retain one such
[FDE start, LEA] pair per object. For example 0x1e5dec8 references
0x64247d0 whose +24 relocation selects 0x2773870, loading
`struct DelayedActionId` at 0x7b9d62.

All 12,192 file bytes agree unmasked. Each complete 32-byte source table
has null drop, size zero, alignment one and a zero method word with
exactly one R_X86_64_RELATIVE at +24 in both images. vtables.bin repeats
the linked source extent for each corresponding target instance.
Method displacements at [14,18) are recomputed at the node method and
literal VAs. All 25 bytes then agree, as do the length-delimited strings.
The VAs are observed placements. No independent address prediction is
claimed. All 91 contiguous next-table substitutions fail through the
pointed-to content despite equal raw words. Each table also rejects a
shifted method addend, shifted literal with recomputed LEA, and flipped
alignment bit.

Trait identity, unit visitor interpretation and the one-slot boundary
are inferred from the linked Rust layout, use and method agreement.
Identical copies cannot establish unique source type or codegen unit.
This covers only the specified census. Other vtables, field slices,
indirect formatter destinations, decoder behavior and module equivalence
remain open. No new code credit or gate changes.

Preflight ran `make doctor` and `make verify`. Verification passed artifact
and import checks then stopped at the pre-existing tools/elf_index.py
packet digest mismatch. Full checks and catalogue integration are centralized.
