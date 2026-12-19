# RE-005 #3912 · Two Action drops with inline Hip3 cleanup

Action-wire, Linux x86-64 artifacts/node/115/hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 46381636e5 plus the action-drop, hip3-star-drop and
hip3-outlined-drop packets. Which code generation choices explain the
two enclosing destructors that call the 290-byte Star drops?

## Evidence

ELF VAs with exclusive ends. The first two columns identify complete
FDEs. The caller addresses are direct branch sites in the ELF.

| FDE | Extent | Callers | Raw | Fixed |
|---|---|---|---:|---:|
| 0x11cd9dc | 0x30277e0..0x30288ba | 0x2f98c85, 0x300397c | 3840/4314 | 3806/3806 |
| 0x125c9a0 | 0x3d58190..0x3d59257 | 0x3d65250, 0x3d6529f | 3818/4295 | 3787/3787 |

Both tables use 90 outer entries, 17 Hip3 entries and 11 Spot entries.
The respective bases are 0x6594a0, 0x659608, 0x65964c and 0x7bce10,
0x7bcf78, 0x7bcfbc. The object reader retains the suffix of the shared
section from each relocation, so the arrays have 118, 28 and 11
elements. Only the indexed prefixes are independent. The byte checks
include the complete section. Dispatch indices refer to cleanup paths.

At outer slot 67, Hip3 slots zero and one have different targets.
Slot one is +2659 in both bodies. Operand +2664 calls a 48-byte
RegisterAssetRequest2 drop at 0x302d870 or 0x3d55ab0. The upper branch
uses operand +3016 to reach Hip3StarOperation at 0x302cb40 or 0x3d59fe0.
All four helpers agree outside their own relocations. No helper credit.

## Implementation and comparison

The private Rust probe adapts RE-005-i3912-action-drop. It retains
the two vote drops, the validator profile and the second asset request.
Plain produces the first body. Keeping Option of DecimalString visible
as another drop produces the second. Omitting RegisterAssetRequest2
from this latter build merges both leading Hip3 slots at +1196 and
gives 4,264 bytes. These controls identify compilation dependencies.
The original codegen units remain unknown. The first child vault set
uses the BTreeMap of Address to unit stand-in for destruction only.
This does not establish any decoding behavior.

Two fresh builds of each configuration give identical comparison.json
and bodies.bin. Two distinct objects, 7,658/8,609 raw, all 7,593 fixed
bytes equal. Each masks 127 four-byte object relocations. Three PC32
table addends in instruction order are -4, 424 and 356. The rest use
-4. GOTPCREL resolves to sdallocx at 68 sites and panic_in_cleanup
at three. Nine of 53 PLT32 fields reach unwind resume. Of the other
44 sites, 38 match helper code outside relocations, four differ in
fixed bytes and two differ in length. See offline.log and comparison.json
for the full lists. CIE, CFI and 256 LSDA bytes agree for each.
No vtable identified. Reversed tables, short bodies and fixed-byte
changes fail. A change inside the last relocation survives the mask.

The 4,295-byte object also agrees outside relocations at 0x3f3a380.
The reuse check rejects that copy. At +503 the vote drops measure
793 vs 788 and at +1301 the outcome drops measure 1189 vs 789.
The build agrees with the 1189-byte callee at 0x3d5a950. No registration
for 0x3f3a380. Final placement, transitive callees, the full denominator
and identity gate remain open.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
From repository root with both locked dependency directories from
RE-005-i3912-action-u8. ThinLTO, import limit 200, 16 codegen units,
opt-level 3, overflow checks and true as linker. Static only.

```sh
p=research/work-items/RE-005-i3912-inline-action-drop
for s in '' b; do
    for m in decimal plain shared; do
        bash "$p/build.sh" work/in71$s-$m work/deps71$s "$m"
    done
    python3 -B "$p/check.py" --build work/in71$s-{plain,decimal,shared}
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use Bash and fresh directories. Add --write on the first comparison
to regenerate, then --register and make catalogue. Next resolve the
two different call destinations before reconsidering 0x3f3a380.
