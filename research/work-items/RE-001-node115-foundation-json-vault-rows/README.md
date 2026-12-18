# RE-001 #3906 · JSON Vault map rows and cleanup

Foundation, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. Can one build account for the object visitor,
the 208-byte row collector and both cleanup destinations?

## Evidence

ELF virtual addresses with exclusive FDE ends. Each comparison uses a
complete post-ThinLTO STT_FUNC. The last column counts four-byte fields.

| Range | Role | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|
| 0x3732d90..0x3733060 | object visitor | 647/720 | 640/640 | 20 |
| 0x36df260..0x36df3e0 | drop on growth unwind | 356/384 | 352/352 | 8 |
| 0x3d93b70..0x3d93cf0 | drop in cleanup loops | 352/384 | 352/352 | 8 |
| 0x3cb53f0..0x3cb5621 | collector control | 511/561 | 505/505 | 14 |

The first three rows cover 1,488 target bytes, 1,355 raw equal and
1,344 equal outside fields. There are two distinct compiled byte
sequences. The two rust-core drops have identical object bytes and
outgoing destinations. Separate compiler symbols reach separate FDEs
through distinct visitor relocations. The collector already belongs to
[RE-001-map-bulk-drop-3cb2d50](../RE-001-map-bulk-drop-3cb2d50/).
It receives no additional registration.

The call at 0x4113348 leads to 0x3c9ce80. Its object arm calls the
visitor at 0x3c9d0b2 and its array arm calls 0x37a4740 at 0x3c9cf71.
Both lead to 0x3feb630 through 0x3f4ba40 and 0x3f5c240 respectively.
At 0x3fec68f the reader references the 13-element Vault description
at 0x7c19ed. Multiplication at 0x3732de0 and growth at 0x43bc69c
agree on 208 bytes.

At 0x3732f30 and 0x373300f the visitor calls 0x3d93b70. The collector
calls it at 0x3cb54a0 and 0x3cb55ef. All four object relocations name
the same LLVM symbol. At 0x3732fe7 the visitor instead calls 0x36df260.
Its symbol demangles identically but lacks the LLVM suffix. The array
arm makes the same distinction at 0x37a4890 and 0x37a4945.
[census.json](census.json) preserves the full references. Caller
enumeration is partial.

The loop drop checks capacities at +56 and +80 and tests the map niche
at +104. A ring scales capacity by 72. A tree advances through 0x3913600
at 0x3d93c36. At 0x3d93c43 the comparison at +24 skips the second
tree for tags below two. The second loop calls 0x39094e0 at 0x3d93cb6.
The cleanup landing path uses 0x3935f50 at 0x3d93cdd.

## Implementation and comparison

This MIT probe uses User and Vault from RE-008-alt-oracle-hip3-template,
the JSON user-quantities key seed and the array-window comparison from
RE-001-node115-l1map-vault-rows. The loops fit VaultUserState entries
and a set of child addresses. Key identity and scalar layout remain
inferred. The probe models the 208-byte specialization only.

[controls.log](controls.log) isolates two effects. With ordinary
`windows(2)` the collector keeps its size but matches only 364 bytes.
For example, at +0x141 it uses movdqu where the target uses movups.
With fixed-size array windows it matches outside fields. Retaining
neither consuming iterator drop gives 162-byte row destructors.
Retaining the set iterator alone gives 270 bytes and the map iterator
alone gives 283. Only both together reproduce the two 384-byte drops.
The visitor qualifies throughout, so its match alone misses both errors.

The replay checks the 2, 21 and 65 row cutovers, key and value error
branches, growth, the duplicate key literal and the relationship tag.
It rejects a one-byte shift, an opcode flip, each changed displacement,
swapped tree iterators and valid but wrong reader, collector and cleanup
targets. Only PC32, PLT32 and GOTPCREL fields with addend -4 are masked.
The CIE personality reference, FDE CIE reference, initial PC and LSDA
pointer are separate from CFI bytes. Only the collector has extra FDE
padding, four trailing DW_CFA_nop bytes (88 vs 84). LSDA bytes agree
for 72, 36, 36 and 60 bytes respectively in table order.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. Use fresh directories from
the repository root. Cargo.lock and build.sh select offline release
ThinLTO, 16 codegen units, overflow checks and v0 symbols. Static only.
Neither the captured program nor the probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-vault-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/vault27-$i"; done
python3 -B "$p/replay.py" work/vault27-1 work/vault27-2 >work/vault27-replay.log
cmp "$p/offline.log" work/vault27-replay.log
bash "$p/controls.sh" vcontrols27 >work/control27.log
cmp "$p/controls.log" work/control27.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.

## Remaining gaps

Zero raw-equal functions. In this build the two dying_next helpers
remain open. At 0x3913600 the candidate spans 958 vs 938 bytes. At
0x39094e0 it matches only 145/938 bytes. Next compare their allocation
and panic paths with the registered sysroot instances. No recursive
helper, vtable, full data or final placement claim. No gate change.
