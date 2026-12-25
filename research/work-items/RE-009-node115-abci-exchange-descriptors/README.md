# RE-009 #3923 · Exchange root descriptors

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The launcher proof began at `7f21f18d2f99514a8d8d5c84635931ecb883bada`
with the [Exchange launchers](../RE-009-node115-abci-exchange-launch/README.md).
This replay checks the three published owners at
`6ee2faf6a2b574824d7c5a9752e6321c7ac8287b`, including the
[Visit descriptors](../RE-009-node115-abci-visit-descriptors/README.md)
introduced in `b54cb079ad306b265d7be26e56261de43a3cc142`.
**All 90 tables already have owners. This packet registers zero windows
and adds zero bytes to progress.** It links each layout to a receiver,
its launcher operands and the measured dispatch and drop behavior of the
Rust probes. The captured ELF is read statically. Only independent Rust
probes run.

## Which descriptor belongs to each receiver?

The 59 singleton inputs of each launcher use 45 distinct trait objects.
The matched launcher at `0x2b7f5b0` addresses tables in
`0x644b2d0..0x644b9d8`. The matched launcher at `0x54423c0` addresses
`0x64a8160..0x64a8868`. These are ELF virtual addresses with exclusive
ends. Each `lea` reaches the start of one 40-byte table through a four-byte
RIP displacement. The corresponding Rust object has a PC32 relocation
at the same offset into its full launcher function.

Each object relocation selects a separate eight-byte-aligned
`.data.rel.ro.*` input section, with size and alignment at +8 and +16.
The method fields at +24 and +32 identify the visitor and constructor.
For 28 of the 45 types a drop field at +0 is also present. The object
uses `R_X86_64_64` with zero addend at those exact positions. The linked
probe and the node use `R_X86_64_RELATIVE`. Each target addend selects
the corresponding indexed FDE recorded by the launcher. These addresses
are target observations. The compiler supplies the field positions,
receiver representation and virtual method roles.

[layout.rs](layout.rs) projects each field from the existing
[Captures type](../RE-009-node115-abci-exchange-launch/launch.rs).
A test-only build measures the field offset, receiver type, size and
alignment, invokes both methods and destroys a boxed trait object.
A one-bit tag records the destructor call. A receiver without drop
glue must leave that mask clear. Both optimization levels agree on
all 59 positions. For the code comparison, the unchanged launcher
source supplies the actual compiler sections. The verifier follows
each section relocation through the linked method body to the type
tag and observer call. The ordered symbol records are in the
[launcher evidence](../RE-009-node115-abci-exchange-launch/records.json)
under `source_methods[tag-1]` for each launcher.

The code reference check scans all of `.text` for RIP displacement
candidates with up to eight trailing immediate bytes. Decoded references
account for all 93 candidates to table starts. The only additional
referrer is the existing ABCI window at `0x566ff20`. Its instructions
at `0x566ff8f`, `0x5670015` and `0x5670086` reference `0x64a8458`,
`0x64a8728` and `0x64a8340` respectively. No `.rela.dyn` addend names any
of the 90 starts. Computed addresses and interior pointers are outside
the reference scan.

## Independent comparison with published descriptors

[tables.bin](tables.bin) preserves 3,600 raw compiler bytes in launcher
and first-use order. [records.json](records.json) records all 90 bindings.
Both files are unchanged from the original launcher proof. The verifier
derives these records from the launchers and the ELF before reading the
published owners. Its optional `--write` can regenerate just these two files.

| Existing data owner | Tables | Code sites | Raw equal bytes | RELATIVE words | Equal bytes outside words |
|---|---:|---:|---:|---:|---:|
| [Visit](../../data-windows/fp-abci-visit-descriptors.json), with drop | 56 | 57 | 2,240 | 168 | 896 |
| Visit, without drop | 30 | 32 | 1,200 | 60 | 720 |
| [Locus](../../data-windows/abci-locus-parallel.json) | 2 | 2 | 80 | 4 | 48 |
| [u64 copies](../../data-windows/fp-abci-root-leaf-copies.json) | 2 | 2 | 80 | 4 | 48 |
| All owners | 90 | 93 | 3,600 / 3,600 | 236 | 1,712 / 1,712 |

The 86 Visit rows use 26 layouts. Their 89 sites account for 3,440 bytes,
including 1,824 relocation bytes. The other four rows carry `excluded`
in the launcher records and `covered` in the Visit scan. They remain part
of this comparison. The two Locus tables at `0x644b2d0` and `0x64a8160`
supply the 27th layout. The upper u64 tables at `0x64a8390` and `0x64a8480`
share the lower pair's layout.

[check_descriptors.py](check_descriptors.py) verifies the node digest,
the three shard hashes, their presence in the registry and the registry
digests of all six source and evidence files. It pins the Visit
[candidates](../RE-009-node115-abci-visit-descriptors/candidates.json)
and [model](../RE-009-node115-abci-visit-descriptors/model.json) by SHA-256,
including the model's source crate and binary through its own digests.
The comparison uses only the two launcher ranges. It checks that every
address has exactly one complete 40-byte window among the three shards.
It follows each owner's relocation pointer to its record and checks the
record VA, target hash, every RELA offset, width, kind and addend, plus
the source file, offset, length, bytes and hash. The Visit candidate at
that address must agree on its disposition, code owners, every reference
site and both method addresses. The Visit label `children` and the launcher
label `create` refer to the same +32 slot.

The Visit model has 93 stand-in layouts. For each selected address, the
launcher object's drop relocation, size and alignment select the expected
model section. Its source bytes and object relocation positions, kinds,
addends and method roles must agree. Across 18 tables, six no-drop
layouts share the same raw bytes and the same two method relocations
as a model with a destructor. For example, `n_8_8` uses method symbols
naming `Td_8_8`. The +0 relocation and the independent boxed receiver
test distinguish drop. Tests substitute the other layout's relocations
for all 18 tables and its byte-identical source offset for the 14 owned
by Visit. Both substitutions fail.

Two lower u64 tables at `0x644b500` and `0x644b5f0` have identical raw bytes
and identical method addends. The referring PC32 sites distinguish ordinal
17 from ordinals 24 and 55. The tests swap the evidence pointers and code
references for both u64 pairs and require rejection. They also reject a
missing or overlapping owner, stale digests, changed source offsets, wrong
layout and aliases that switch method roles.

All 1,888 relocation bytes are zero placeholders. Their raw equality
alone is insufficient. Removing the destructor of `perp_dexs` in a new
Rust build leaves both the 4,668-byte launcher and the 40-byte table
raw-equal to the originals. The verifier rejects the missing relocation.
A second build changes a 16-byte guard's alignment from 8 to 4. Its
launcher is unchanged and the size/alignment check rejects its table.
The Python tests also flip every byte of every table, change every
target addend and remove every relocation in turn.

## Cross-check of the two native method sets

For both visit and create, 27 out of 45 target pairs use the same address.
The other 18 pairs differ only at decoded external call, jump or RIP
operands. The same diagnostic holds for 23 out of 28 drop pairs. Five
pairs have unequal lengths. The offsets in `native_method_pairs` are a
native-to-native diagnostic only. They do not mask any data or code
comparison in the registry.

| Field | Lower drop VA and bytes | Upper drop VA and bytes |
|---|---|---|
| bridge2 | `0x2c95fb0` · 776 | `0x5630e50` · 554 |
| c_staking | `0x2c9beb0` · 1,342 | `0x5637af0` · 1,236 |
| hyper_evm | `0x2c99a40` · 1,290 | `0x5635bb0` · 827 |
| lhvt | `0x2c831c0` · 687 | `0x56216f0` · 383 |
| advt | `0x2c87e70` · 687 | `0x5624f10` · 383 |

## Replay

The [offline log](offline.log) preserves the original two probe builds,
the static replay and their negative results. The old shard hash there
describes a superseded output. The final section records the current
comparison with published owners, its offline rebuild, the two-file
regeneration check and the seven tests. A separate rebuild of the Visit
crate reproduced the [published object hash](../RE-009-node115-abci-visit-descriptors/offline.log)
`e984f7ca27b43ae80843bb3de402ca3e79cb89bb8e1197ae6c5f74431cab2391`.
From the repository root use Linux
x86-64 and the vendored offline dependencies of the launcher packet.
The locked Cargo build defaults to `work/exchange-launch`. To reuse
its artifacts, pass `--deps work/exchange-launch/release/deps` to the
rebuild or regeneration command.

```sh
p=research/work-items/RE-009-node115-abci-exchange-descriptors
export CARGO_HOME="$PWD/work/empty" CC=gcc-13
mkdir -p "$CARGO_HOME"
rustfmt +1.95.0 --edition 2021 --check "$p/layout.rs"
python3 -B "$p/check_descriptors.py" --rebuild
python3 -B "$p/check_descriptors.py"
python3 -B -m unittest discover -s tests -p test_abci_exchange_descriptors_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The field names are inferred from the
[checkpoint map](../RE-009-node115-checkpoint-to-root-slots/README.md).
The modeled types preserve observed storage and drop behavior at the
descriptor boundary. Their witnesses identify dispatch roles. The
original Rust type names and nested operations remain open. This check
covers only the 90 selected descriptors and the three named owner shards.
It does not repeat the original full Visit scan or claim target method
bodies, new registrations or a milestone gate. How the five unequal
destructor pairs partition their cleanup calls remains open.
