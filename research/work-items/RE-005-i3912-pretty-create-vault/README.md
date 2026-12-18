# RE-005 #3912 · CreateVault in pretty JSON

Component action-wire on Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base fafd4f6fbf. Can one field layout reproduce both the
declared count and the conditional maxUsdcFee call? One complete FDE
qualifies outside relocations. No node execution, helper credit or
gate change.

## Evidence

ELF VAs. The direct call at 0x36b02d7 in the 0x36aef70 dispatch follows
an eight-byte advance of the payload pointer. Both dispatch blocks
in census.json reference Action, CreateVault, type and createVault
with lengths 6, 11, 4, 11. The enum layout of the small build differs.
Only [0x46c8cb0, 0x46c9106), FDE 0xef520c, is compared.

At +17 the writer loads word zero into r13. A comparison against one
followed by subtract-with-borrow from five supplies 4 for zero and
5 otherwise. The tagged struct call at +51 takes CreateVaultAction,
length 17, and that field count. The following offsets are relative
to the writer start.

| Field | Key or entry call | Input and next call |
| --- | ---: | --- |
| name | +127 | pointer +24, length +32, escaped contents at +230 |
| description | +283 | pointer +48, length +56, escaped contents at +386 |
| initialUsd | +443 | word +64 loaded before the key, decimal conversion at +517 |
| nonce | +594 | word +72 loaded after the separator, formatted write at +662 |
| maxUsdcFee | +695 | whole payload address passed to 0x4653d90 |

The test at +672 skips directly to +700 on zero. Both paths finish at
the end call +703. In 0x4653d90 the tag comparison at +89 uses one for
the numeric path, which calls 0x46ef580. The other path contains null.
Thus the caller omits the key on zero even though the general entry
helper can encode null. This does not establish that tags above one
are valid. driver.rs models the first two words as a tag and u64,
followed by two string wrappers, a copied u64 and a nonce newtype.
The type names and original Rust representation remain inferences.

## Implementation and comparison

The offline build uses the locked RE-010 rmp0814 dependencies, rustc
1.95.0, one codegen unit, ThinLTO, checked overflow and optimization
level 3. profile.py specializes a temporary serde_json 1.0.154 copy
to borrowed writers. It outlines the key, optional entry, end and
syntax paths. The Nonce newtype delegates to a compact decimal writer,
which produces the same integer text without indentation of its own.
These specializations control inlining. The target gives no evidence
of source-level string tests on the field or type names. Extra supplies
an unconstrained count and name to the same tagged serializer. A
vector-length count in Extra let LLVM drop the count argument and
produced only 1,096 bytes. Other variants provide build context.

Two fresh builds produced identical object bytes and records. The
object matches 993/1,110 raw bytes. Both object and linked code match
986/986 outside 31 four-byte PC32, PLT32 and GOTPCREL operands with
addend -4. CIE and FDE range and program agree after excluding the
CIE distance and initial PC. Neither side has an LSDA. The fixed-five
control retains the conditional write but produces 1,116 bytes. Replay
rejects truncation and flips one bit per byte, checking every masked
mutation changes its destination.

## Limits

The escaped string, syntax and panic helpers match outside their own
relocations. Syntax unwind is open. The panic location moves from line
664 to 675. The tagged struct, key, optional entry, end and reserve
helpers have different sizes, recorded in offline.log. The build uses
one 322-byte itoa conversion via a five-byte jump and a 124-byte
formatted writer. That inner conversion matches 0x46ef580 outside its
relocations with equal unwind. The 434-byte 0x43cdf40 inlines conversion.
Both target tables contain the same 200 decimal-pair bytes. The only
indirect copy in the writer goes through the memcpy GLOB_DAT slot.
No vtable call identified. External implementations, nested relocations,
placement and whole-ELF identity remain open. Next compare the outlined
entry's null and numeric paths against 0x4653d90.

## Reproduce

Run from the repository root using fresh output paths and cached
dependencies. The build log in offline.log used the same scripts
and source staged in work/lane20/vault. The ELF reader uses pyelftools
and the helper checks from RE-005-i3912-tagged-order-arms.

```sh
d=research/work-items/RE-005-i3912-pretty-create-vault
bash "$d/build.sh" work/vlt20a
bash "$d/build.sh" work/vlt20b
python3 -B "$d/census.py" --builds work/vlt20a work/vlt20b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write with --builds to regenerate the records. Initial registration
uses `python3 -B "$d/register.py"` and `make catalogue`.
