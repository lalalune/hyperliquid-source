# RE-001 #3906 · Foundation bounded diagnostics on Linux x86-64 node #115

The writer table connects 16 previously uncompared 120-byte diagnostic adapters
to foundation. Six occur in the mapped inventory as bracketed leads and ten
are missing there. The coordinator can review all 16 as **generic outer body**
candidates (1,920 bytes). The lines marked `open mapped` in [offline.log](offline.log)
give start, historical inventory membership, raw equality and callback extent.
No registration, ownership transfer or milestone change is included.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64, base `b7afab26968638c5f50e58fd5f8796fe725a398a`.
  Static replay below. The log captures the compiler, decoder and comparison results.
- Proof of change: the mapped inventory and foundation primitive comparisons
  left the concrete consumers and shared writer binding unresolved. The verifier
  builds the repository adapter with eight independent Debug inputs and checks
  both directions of the binding against the authenticated ELF.
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

From the checkout root with the node-115 FDE index available, run

```sh
p=research/work-items/RE-001-node115-whole-foundation-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --snapshot >work/whole-foundation-replay.log
diff -u "$p/offline.log" work/whole-foundation-replay.log
```

Use plain `python3 "$p/verify.py"` after new registrations. The snapshot option
also requires the original candidate set and checks overlap against the root
registry and referenced shards. The compiler invocation in build() uses
rustc +1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO, one CGU,
v0 mangling and saved temporary objects. Neither ELF is executed.

## Observations

The independent selector reads indexed 120-byte text FDEs and seeks the
writer-table LEA at +35. It rechecks the pcrel start, CIE pointer and range
in .eh_frame. All 22 hits decode through both returns. Four already have
foundation comparisons and two have ABCI comparisons. The ABCI case at
0x41ca900 loads through 0x64e0120 to 0x1688720 and is excluded from the
direct comparison. All 21 direct bodies match the eight compiler objects
outside five four-byte relocations. None is raw equal. The raw counts compare
against unlinked object sections with zero displacement placeholders.

| Field offset | Relocation and resolved role |
| --- | --- |
| 26 | PC32 Debug callback, target FDE per log |
| 38 | PC32 writer vtable 0x6482698 |
| 45 | PC32 single argument template 0x43b857 |
| 61 | GOTPCREL 0x64df6f0 relocated to core fmt write 0x1680500 |
| 103 | PC32 five-byte exhaustion marker 0x7c7014 |

The 10,000-byte budget, formatter error exit at +115, zero-budget path
at +88 and downstream indirect write at +112 remain unmasked. The writer
table header is (0,16,8). Its three RELATIVE targets agree with the object
method order. write_str and write_char are raw equal (73 and 251 bytes).
write_fmt matches outside +9 and +15 disp32 fields, which resolve back to
the table and core writer slot. These methods already have comparisons.

The .text RIP-relative LEA scan finds 72 references in 13 decoded caller
FDEs. For the 35 references to candidates, the verifier follows the immediate
stack store to the next call without an intervening branch, derives the
argument index from the 16-byte stride and parses the short-literal template.
The 17 calls resolve to alloc format_inner or std print. Each sink line gives
call VA followed by LEA VA, adapter VA and the first field bound by that store.
Register reuse can bind more fields. The vault call uses a prior r12 stack
base definition, checked locally without proving all paths into that block.

## Inference and limits

The shared implementation and call pattern support foundation adapter
ownership even when the diagnostic belongs to another component. The
instantiating crate and concrete Rust types remain inferred. Five probe
types exercise generic substitution only. The Ntl, Ntli and UsdcNtli
hypotheses additionally reproduce the three 199-byte callbacks' instruction
sequences modulo the specific load scheduling differences checked in the
verifier. Their names, signed or unsigned number formatter, Perp descriptor,
templates and closing delimiter are checked separately. All three **fail**
the strict relocation comparison (18, 18 and 59 differing bytes). No callback
credit is requested. The verifier rejects a swap from UsdcNtli to Ntli
even though the generic comparator accepts that displacement, and separately
rejects a changed error branch.

This selector misses other code shapes and non-LEA references. Catalogue
callback labels indicate prior comparisons and do not validate transitive
dependencies. Seven candidate callback starts lack catalogue comparisons,
including the three above. The downstream formatter's dynamic dispatch,
other runtime families, cross-component ownership and full ELF closure
remain open. The 22 bodies supply no module denominator. Identity stays false.
