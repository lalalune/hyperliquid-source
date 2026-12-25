# RE-009 #3923 — ABCI diagnostic vtables in Linux x86-64 node #115

Can a linked Rust reconstruction account for the entire one-method table behind
each of the 36 previously placed ABCI diagnostics, including the pointer to
the formatter and its string?

Base main bf0aa906413e5f939677e90712503e713629347f. Target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs.

**Valid and partial.** [Root digest selector](../RE-009-node115-root-digest-selector/README.md)
identifies lalalune/hyperliquid-source#3923. This is a local scope assessment.
The [census](../RE-009-node115-abci-vtable-census/README.md) supplies candidate
table and slot VAs and explicitly leaves table comparison open.
[Visitor placement](../RE-009-node115-abci-visitor-placement/README.md)
already compared methods and supplies method-to-text and pool placements.
The new result joins those two inputs through actual rebuilt object and PIE
relocations, compares the tables and checks their consumers. None of the
84 spans overlaps the 17,078 #115 data rows checked at base.

## Evidence

- Change types: non-ui
- Test results: On the base above with this packet, fresh emission and independent rebuild agreed. All 420 individual corruptions and four adjacent-object substitutions were rejected. `make doctor` ran. `make verify` passed artifact and import checks then stopped at the existing tools/elf_index.py packet digest mismatch. Full checks and registration remain centralized.
- Proof of change: [Records](records.json) trace 327 RIP-relative LEAs to 84 tables, 2,688 raw-equal bytes including 672 zero slot bytes. [Candidates](candidates.json) are separate coordinator rows for these tables only. [Source excerpts](tables.bin) come from the newly linked probe, in ascending target VA order.
- Runtime logs: [Offline comparison](offline.log). Static ELF reads only. Neither executable was run.

From repository root with the supplied work/index/node-115-fde.tsv, run

```sh
d=research/work-items/RE-009-node115-m-abci-b
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py"
```

For initial generation and the pre-registration overlap check I ran

```sh
python3 "$d/replay.py" --emit
python3 "$d/replay.py" --check-registry > "$d/offline.log"
```

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ld available 2.42.
Replay invokes rustc 1.95.0 (59807616e 2026-04-14) with a temporary OUT under work/

```sh
rustc +1.95.0 --edition=2021 -O -Clto=thin -Ccodegen-units=1 -Crelocation-model=pie -Csave-temps --out-dir "$OUT" "$d/probe.rs"
```

The MIT probe imports project MIT src/node115-abci/src/state/expected.rs
(SHA-256 92d5ef8db442cf49b303dade3ea7af013d8a46bd2dca49a5ac02120ef071f170).
Use this checkout and toolchain for recorded probe VAs.

## Observations and interpretation

The DIAGNOSTICS fat pointers have R_X86_64_64 metadata references to
complete 32-byte sections. Each has one absolute relocation at +24 to
a 25-byte Display method with one PC32 string reference at +14, addend -4.
The linked probe_chain lists table, method and literal VAs. Both stages
agree on the table bytes and the PIE uses R_X86_64_RELATIVE at +24.
On #115 the same raw words are null, zero size, alignment one and zero.
Every dynamic field and addend is checked separately. No byte masks.
Reapplying the compiler PC32 relocation at the prior placements reproduces
each complete indexed method and the referenced string span matches exactly.

For example the LEA at 0x1f3dd5f addresses 0x6426370, whose slot resolves
to 0x22f5c60 and then to "struct AbciStateDe" at 0x7b9a20. Each xrefs pair
is the enclosing FDE start and LEA address. Linear decoding from that start
checks instruction boundaries. This scan covers the indicated LEA encoding,
without claiming CFG reachability or all possible reference forms.

The single-method boundary is inferred from the whole compiler section,
base references and relocation shape. Display is a structural model.
Original trait identity, selection logic, field decoding and other tables
remain open. Target placements are prior evidence, so the comparison does
not independently predict linker addresses. Identical tables sharing a
method remain indistinguishable by contents. No additional code credit,
module equivalence or gate change is claimed.
