# RE-005 #3912 · SystemBole in indented JSON

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 43381b3b55737cde2159fc460db5d531d1e59b61 plus the lane's pretty-sets
profile. This measures one payload FDE. No helper, twin or gate credit.

## Evidence

ELF VAs, exclusive ends. In the 0x36aef70 dispatcher the block at
0x36af62e advances the argument by eight and calls 0x46abb80 at 0x36af68d.
Both dispatch blocks pass Action, SystemBole, type and SystemBoleAction.
The fourth string is also the payload struct name. FDE 0xef3eb0 covers
[0x46abb80, 0x46abeb5). See census.json for raw caller blocks, resolved
operands, helper hashes and unwind records.

The tagged struct call at +40 specifies three fields. After the operation
key, the call at +184 passes payload+24 and tests RAX for an error. The
jump table at 0x7bca38 in 0x3d4ee80 maps the four indexes in order to
borrow, supply, repay and withdraw. The comparison checks all four signed
table entries, case starts and string references in both binaries.
The token load at +284 reads the eight bytes at payload+16 and calls
0x4301950. The wei call at +374 takes the base pointer with a three-byte
key. The caller clears EAX immediately afterwards.

The wei helper at 0x4653d90 reads the first two words and checks the
first against one at 0x4653de9. One selects decimal formatting of the
second at 0x4653df2, the other branch stores null at 0x4653e46. The
operation and optional value projections follow these paths. Invalid
tags, exact source wrappers and general error behavior remain unknown.
The closing formatter checks for zero indentation before decrementing,
and conditionally passes one newline byte to 0x3d984d0.

## Implementation and comparison

driver.rs uses the repository BoleOperation, a newtype token and optional
u64. It projects the optional field write to an in-memory Vec as infallible
using expect inside the outlined helper. This is a caller ABI hypothesis.
The helper's error behavior remains open. Its address is retained to keep
the key and value arguments. Other variants serve as compilation context.
profile.py specializes the borrowed writer, outlines the newline write and
inlines indentation in a temporary serde_json 1.0.154 copy. build.sh uses
the locked RE-010 rmp0814 dependencies, Rust 1.95.0, optimization level 3,
checked overflow, ThinLTO and two codegen units.

The two builds reproduced bodies.bin and census.json. The 821-byte object
has 724 raw equal bytes. Both object and linked body agree at all 721
positions outside 25 four-byte PC32, PLT32 and GOTPCREL operands with
addend -4. The CIE and CFI agree without an LSDA. Replacing newtype
serialization with direct u64 preserves the size and swaps the two loads
at +280 through +287, changing six fixed bytes. Replay rejects truncation
and checks a bit flip at every position. A masked flip must change the
decoded address. The memcpy GLOB_DAT at 0x64df508 is used directly for
digits and through RBP at +520. No vtable dispatch identified here.

## Limits

Compiled and node lengths differ for operation (452/394), optional
(503/354), key (522/520), newline (108/106) and reserve (127/142).
The tagged struct differs at +94 through +108. The digits helper uses
the same 200 decimal-pair bytes with a bound of at least 21 in the build
versus greater than 20 in the node. Syntax and panic agree outside
relocations. Exception data, source paths, linked placement and nested
operands remain unresolved. Next compare the optional field against the
existing 0x4653d90 dependency registration.

## Reproduce

Run from the root with cached locked dependencies and fresh outputs.
The logged runs reused two separate Cargo dependency directories from
pretty-finalize via CARGO_TARGET_DIR. Both the driver and serde_json
are recompiled. The ELF utilities come from tagged-order-arms. Static
inspection only, with no node or rebuilt executable run.

```sh
d=research/work-items/RE-005-i3912-pretty-bole
bash "$d/build.sh" work/bol18a
bash "$d/build.sh" work/bol18b
python3 -B "$d/census.py" --builds work/bol18a work/bol18b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the dual comparison to regenerate the records. Initial
registration uses `python3 -B "$d/register.py"` and `make catalogue`.
