# RE-010 #3919 | Locus cleanup after partial exchange state reads

Exchange, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 485a9c7ab9 plus the adjacent exchange packets. Static ELF VAs,
exclusive ends. No gate change.

## Evidence

The two 23,802-byte Locus readers at 0x1ac8460 and 0x49abeb0
call 0x18a9570 at 0x1acd737 and 0x1acda74, and 0x487d520 at
0x49b1187 and 0x49b14c4 respectively. A scan of .text for E8/E9
rel32 references followed by caller FDE disassembly confirms 44 calls
and one jump from 26 FDEs across the eight copies. This excludes
indirect references. [offline.log](offline.log) lists all caller
and callee ranges and instruction addresses.

At 0x18a95b0 the vector loop calls [the 0x510-byte clearinghouse
element drop](../RE-010-i3919-exchange-house-drop/README.md).
0x18a95dc and 0x18a95e8 adjust the argument by +0x80 and +0x7d8
before calls to 0x18a7e30 and 0x18a1370. The outer iterator call
at 0x18a9707 goes to 0x2481f00. At 0x18a970c the +0x670 argument
is passed to BolePool cleanup at 0x189f080. The landing pad uses
+0x968, +0x9f8, +0x670 and +0xb78 at 0x18a9a63..0x18a9a8e.
These sites, statement order, two reader edges and the field
offsets in the [Locus harness](../RE-008-fam-a-order-decoders/state/l/src/locus.rs)
support attribution to exchange state cleanup.

## Implementation and comparison

[probe.rs](probe.rs) reuses the MIT layout harness with a set as
the value of uaR. The item is a 16-byte layout model informed by
the [seven variant reader](../RE-008-locus-uar-item-115/README.md).
Payloads and unnamed variants remain stand-ins. The private module's
spot type is inferred by projecting the public scl field. Retaining
the iterator methods for the inner set, qus and msc and retaining
the outer map iterator destructor gives 1,379 bytes. Omitting the
last root produces 1,299 bytes in the same build profile.

Eight complete FDEs match outside 42 four-byte RELA operands each.
One distinct compiled body. 9,782/11,032 raw bytes equal, 9,688/9,688
fixed, eight relocation-qualified, zero raw-equal bodies. Every
same-length FDE was screened. Shifted starts, shifted referents and
a bit change at each byte fail. CIE, CFA and the 97-byte LSDA agree.

[census.json](census.json) gives offsets and observed destinations in
relocation order. PLT32 calls bind to compiler functions or unwind
resume. GOTPCREL transfers check the deallocator, overflow and cleanup
slots. PC32 references name hashbrown raw/mod.rs at 2489:9 and 169:43.
The source and target path prefixes differ. Only the suffix and line
and column agree. Placement uses the observed addresses and tests
symbol consistency. It does not predict the original linker layout.

The helpers table records symbol, target and built lengths, compiled
hash and fixed difference offsets (null for unequal lengths). In
this build 28 of 80 distinct internal destinations match outside
relocations and 52 differ in length. No helper credit here. Separate
registry entries cannot establish that one build reproduces all callees.
For instance the compiled ClsItem is 335 bytes against 1,097 at
0x230f810. Allocator implementation, data, vtables and global unwind
placement remain open. Next check the 206-byte tree drop at 0x2475fb0
called from 0x18a9816.

## Reproduce

From repository root, Linux x86-64, Rust 1.95.0, Python 3, pyelftools
0.33 and Capstone 5.0.7. Two independent locked offline builds, with
final linking suppressed. No captured or probe executable runs.

```sh
set -eu
p=research/work-items/RE-010-i3919-exchange-locus-drop
d=$(mktemp -d work/locus-drop.XXXXXX)
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    bash "$p/../RE-010-i3919-exchange-locus-elements/build.sh" "$d/deps-$n"
    bash "$p/build.sh" "$d/$n" "$d/deps-$n"
done
python3 -B "$p/compare.py" "$d/a" "$d/b" >"$d/log"
cmp "$p/offline.log" "$d/log"
```

Initial capture adds --write. Registration uses
`python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --register`.
