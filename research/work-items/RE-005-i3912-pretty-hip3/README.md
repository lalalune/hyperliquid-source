# RE-005 #3912 · Hip3LiquidatorTransfer in indented JSON

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 43381b3b55737cde2159fc460db5d531d1e59b61 plus the lane's pretty-sets
driver and dependency profile. One complete payload comparison. No helper
or twin credit and no gate change.

## Evidence

In the 0x36aef70 FDE, the block at 0x36afbec adds eight to the payload
pointer. The call at 0x36afc4b reaches [0x46d7390, 0x46d786b), FDE
0xef6108. All addresses are ELF VAs. Both callers supply Action,
Hip3LiquidatorTransfer, type and hip3LiquidatorTransfer. See census.json
for their instruction bytes, string addresses, resolved helper and data
operands and unwind programs.

The payload calls 0x471ba50 with Hip3LiquidatorTransferAction and three
fields. The keys at 0x7da823, 0x7da826 and 0x7da77f are supplied to
0x4713ba0 in this order.

| Key | Data observed in the FDE |
| --- | --- |
| dex | Pointer and length at +8 and +16 in the payload, quoted text via 0x46708b0 |
| ntl | Eight bytes at +24 loaded before the key, decimal conversion at 0x46ef580 |
| isDeposit | Byte at +32 loaded at code offset 413, bit zero tested at 498 |

The test and branch bytes are 40 f6 c5 01 74 39. Set takes the four-byte
true write, clear takes the five-byte false write. This projection agrees
on 0 and 1. At 2 a whole-byte conversion would give true and the observed
test selects false. That distinguishes the instructions without claiming
2 is a valid source bool or running a malformed input.

## Implementation and comparison

driver.rs uses string and integer projections and converts the bit to a
bool before passing it to the field serializer. The exact source wrappers
and validation are unknown. Peer variants supply code generation context.
profile.py specializes a temporary serde_json 1.0.154 copy for borrowed
writers with inlined value writes and outlined keys and decimal conversion.
This models the observed code generation. The compiler uses two codegen
units, ThinLTO, optimization level 3, checked overflow and Rust 1.95.0.

Two builds agree on the object excerpt and comparison records. Raw equality
is 1,134 of 1,243 bytes. All 1,127 positions outside 29 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4 agree in the object and linked
body. The CIE and CFI match with no LSDA. The whole-byte control also
measures 1,243 bytes but emits 40 84 ed 74 39 at +498. Replay checks a
truncation and one bit flip per byte. Flips in a masked field must change
the decoded destination. The memcpy references use GLOB_DAT at 0x64df508,
directly for the digits and via RBP at +728 for indentation. No vtable
dispatch was identified in this window.

## Limits

The tagged struct differs at +94 through +108 in its 784-byte body.
The digits helper compares against 20 with ja in the node and 21 with
jae in the build. Its 200 decimal-pair bytes and CFI agree. The key,
escape and reserve helpers have different sizes in the build and node
(522/520, 554/552 and 127/142). Syntax and panic agree outside their
own relocations. Syntax exception data, panic source paths, nested
operands, external implementations and linked placement remain open.
Next isolate the shared two-byte size difference in the escape writer.

## Reproduce

From the repository root on Linux x86-64 with the locked RE-010 rmp0814
dependencies cached, use fresh build directories. The logged runs reused
the separate Cargo dependency directories from the two pretty-finalize
builds through CARGO_TARGET_DIR. The driver and serde_json are rebuilt
in each run. The comparison uses the tagged-order-arms ELF reader. No
captured or rebuilt executable runs.

```sh
d=research/work-items/RE-005-i3912-pretty-hip3
bash "$d/build.sh" work/hip18a
bash "$d/build.sh" work/hip18b
python3 -B "$d/census.py" --builds work/hip18a work/hip18b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the dual comparison to regenerate the records. Initial
registration uses `python3 -B "$d/register.py"` and `make catalogue`.

## Revalidation on a8951b7625

After the upstream OrderWire change, rebuilding against the original record
failed on two anonymous symbol names. The LLVM suffixes for the panic text
and location changed. The two additional builds in work/hip18m and
work/hip18n agree exactly with each other. The refreshed census uses these
names. The complete diff and both hashes are in offline.log. All body bytes,
operand offsets, referenced bytes, helper comparisons, controls and unwind
records stayed identical. No additional mask or comparison credit.
