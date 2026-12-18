# RE-005 #3912 · Liquidate in pretty JSON

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build inputs from e0247d89ff. Static comparison of one complete action
writer, with no new helper credit or gate change. The question is how
the writer distinguishes an isolated asset, an absent cross map and
a present cross map while borrowing the two addresses.

## Evidence

ELF VAs throughout. FDE 0xef6548 covers [0x46dae30, 0x46db31a).
Within the dispatcher at 0x36aef70 the block at 0x36b08a3 advances
the payload pointer by eight, places four string pairs and the writer
pointer on the stack and calls this extent at 0x36b0902. Both caller
records in census.json retain the bytes, addresses and checked lengths
of Action, Liquidate, type and liquidate. The standalone caller already
receives the inner payload. It does not reconstruct the outer enum.

Offsets relative to 0x46dae30 follow. The call at +40 passes
LiquidateAction and count 3 to 0x471ba50. Key calls go to 0x4713ba0.

| Field | Key call | Source and write |
| --- | --- | --- |
| user | +116 | +131 takes payload+32. +217 calls 0x3ee7590 with 20 input and 42 output bytes. |
| defaultLiquidator | +251 | +266 reloads the serializer, +271 takes payload+52. +352 calls the same encoder. |
| request | +386 | +457 loads the first payload word. +464 compares it with the constant from +429 plus one. |

The word values below describe the observed comparisons on valid input.
They do not establish validation for arbitrary bit patterns.

| First word | Branch and data |
| --- | --- |
| 0x8000000000000002 | Isolated at +499, asset read as 32 bits at payload+8 at +555, key at +578, decimal conversion at +631. |
| 0x8000000000000001 | Cross at +678, liquidator_to_assets at +754, equality at +796 selects literal null at +817. |
| Other | Same Cross key. The branch at +799 reaches the map call at +859 with the payload base. A nonzero result at +864 exits before the value-present flag is set. |

Both variant calls pass one field to 0x4593400. Tag 2 returns the
error via +54. The two tag 1 checks at +547 and +726 branch to the
unreachable path. Successful variants share 0x4734790 at +882.
Empty output skips closing indentation at +897. Zero depth on the
nonempty path takes the subtraction overflow branch at +910. The
indentation loop loads memcpy from 0x64df508 and calls it at +1000.

The 219-byte map helper at 0x4525690 scales three indices by 48 at
+112 through +141. Its call at +209 reaches 0x462c640. That traversal
passes lengths 42 and 20 at 0x462c958 before calling 0x3ee7590 at
0x462c974. It calls 0x45f8db0 at 0x462ca2d. This nested writer also
calls the isolated asset converter at 0x45f9008 and 0x45f9227.
These observations support an address paired with a collection of
u32 assets. BTreeSet and the private wrapper types remain inferences
guided by src/node115-alt-trading-action-serialize/src/types.rs.

## Implementation and comparison

driver.rs implements the tagged pretty writer with a borrowed Vec,
the existing L1Map and hex implementation, and a request enum.
profile.py specializes an isolated vendored serde_json 1.0.154 copy
for this experiment. It outlines keys, sequence traversal and
delimiter writes, shares the invalid map path and adds a deferred
value accessor for the second address. That accessor obtains the
field after matching the map state. Retained function pointers and
a variable variant writer keep the helper arguments general. This
models code generation without claiming the original build profile.

Two clean rustc 1.95.0 builds with ThinLTO, checked overflow, opt-level
3 and one driver codegen unit give the same object body, relocation
records and linked checks. The raw object agrees on 1,083 of 1,258
bytes. Object and linked writer both agree on 1,074 of 1,074 bytes
outside 46 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
The CIE and CFI agree after excluding the CIE reference and initial PC.
Neither writer has an LSDA. The eager control preserves length but
reverses the serializer load and address computation at +266..274.
Replay rejects truncation and flips one bit at every byte, checking
each masked change alters the resolved destination.

## Limitations

census.json binds each operand, helper size and hash. The map helper
agrees outside its own relocation with equal CFI. Its nested traversal
differs in size, 2,380 bytes compiled versus 1,870 in #115. The
321-byte decimal helper resolves the same 200 digit bytes and differs
at +276 and +277. The unsigned test is above 10 in #115 and at least
11 in the build. Both the map and decimal helpers already have registry
entries. The syntax and two panic helpers agree off relocations.
Syntax exception metadata remains open. Three panic locations in
ser.rs differ between build and node. Tagged struct, key, address,
variant begin and end, delimiter and reserve bodies have unequal
lengths. Deeper calls, data and linked placement remain open. No
vtable edge identified in this writer. No runtime or whole-ELF claim.
Next compare the 0x462c640 traversal with an outlined asset set writer.

## Reproduce

Run from the repository root on Linux x86-64 with binutils, pyelftools
and the locked dependencies cached. Use two fresh output directories.
build.sh uses the RE-010 rmp0814 harness lockfile. The ELF and helper
readers come from RE-005-i3912-tagged-order-arms. The captured node and compiled probes are never executed.

```sh
d=research/work-items/RE-005-i3912-pretty-liquidate
bash "$d/build.sh" work/lane26/la
bash "$d/build.sh" work/lane26/lb
python3 -B "$d/census.py" --builds work/lane26/la work/lane26/lb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add `--write` to the two-build command to regenerate the evidence.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
