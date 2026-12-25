# RE-005 #3912 · Liquidate in the owned MessagePack writer

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can one typed writer account for both request alternatives and the entire
function at 0x25e6f90? All addresses are ELF VAs.

## Observations

The [dispatcher inventory](../RE-005-i3912-action-rmp-fields/operands.tsv)
gives a call from 0x2bcbbf0 at offset 7143 (operand). The code at
0x2bcd771 adds eight to the payload pointer. The four strings at
0x60dc8a, 0x60dce4, 0x45a144 and 0x60c4e2 are Action, Liquidate, type and
liquidate. The call at 0x2bcd7d6 targets the whole .text extent
[0x25e6f90, 0x25e752a), FDE 0xd2c1cc. The [census](census.json) records
the block bytes after the pointer adjustment, addresses, code hashes,
unwind bytes and operands of the rebuilt and target writers.

* The writer takes its destination from descriptor +64. Destination
  +27 selects fixmap 0x84 or fixarray 0x94. Map mode writes the tag key
  and the three keys user, defaultLiquidator and request. Both modes
  write the tag value before the payload fields.
* At +114 and +234 from the function start the two references use
  payload +32 and +52. Calls at +218 and +337 pass the seven-byte
  Address literal from 0x5ed201 to 0x226e3e0. Both check for result
  0x8000000000000004. A mismatch bypasses request encoding.
* At +436 the first payload word selects Isolated on equality to
  0x8000000000000002. Both paths start a one-entry map, emit the
  variant string and write a one-field map or array. Isolated writes
  the conditional asset key and sends a dword at +8 to 0x25e9f10.
  Cross passes the original request pointer and the twenty-byte
  liquidator_to_assets key to 0x21f6730. Fifteen reserve sites reach
  0x231e050. No indirect transfer or vtable reference was observed.

## Reconstruction and checks

The [Rust probe](driver.rs) adapts the MIT address, map and payload
definitions in src/node115-alt-trading-action-serialize at 2eb80429e5.
The request niche, map internals, concrete private types and unused
configuration fields remain inferred. The probe models the two helper
interfaces with rmp-serde calls. Their own implementations and config
handling remain outside the comparison. The [build](build.sh) uses
the locked RE-010 harness with rmp 0.8.14, rmp-serde 1.3.0 and serde
1.0.229. Rust 1.95.0, opt-level 3, ThinLTO, overflow checks on, one
driver codegen unit and LLVM inline threshold 150. These are probe
settings. Neither executable is run.

Two fresh builds reproduce [one object body](bodies.bin). The object
matches 1,339/1,434 bytes raw and 1,326/1,326 outside 22 PLT32 and
five PC32 fields (four bytes each, addend -4). The linked function
also agrees outside those fields. The [checker](census.py) resolves
every call against its local symbol and target destination and checks
the referenced bytes in the object and both images. The CIE and FDE
program match after excluding the CIE distance and initial PC. No LSDA.
Applying the checked destinations to a scratch copy recovers the
target bytes. Flipping a bit in every byte separately breaks the fixed
comparison or changes a destination. Both extent mutations fail.

The control replaces each one-entry write_map_len with direct emission
of the fixmap marker. It preserves the size and operand offsets. Eleven
fixed bytes change in the Isolated string write and capacity slow
paths due to different registers. An earlier inline(always) string
helper with direct markers produced 1,428 bytes.

All five local helper extents differ. [Raw counts](offline.log) include
the 14 versus 219 byte newtype helper and 3,669 versus 375 byte Cross
field helper. This is a relocation-qualified parent only. No helper,
caller, twin, behavior, full-component identity or gate credit. The
separate borrowed-buffer route at 0x25e5fe0 remains open. Next isolate
its fallible string and struct-variant calls.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Cargo and rustc 1.95.0.
Run at repository root using fresh output directories.

```sh
p=research/work-items/RE-005-action-liquidate-25e6f90
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/lqpacket85e
bash "$p/build.sh" work/lqpacket85f
python3 -B "$p/census.py" --builds work/lqpacket85e work/lqpacket85f | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
