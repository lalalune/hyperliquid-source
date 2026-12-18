# RE-005 #3912 · SpotDeployAction variant byte visitors

Component action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference bf7b68e049. Can the two unmeasured FDEs in the RE-010 mapped
inventory be tied to specific variant names, tags and error paths?

## Evidence

Original ELF VAs with exclusive ends. Each caller contains two direct E8
references. The two Rust instances have distinct bodies.

| Caller and calls | FDE and code | Table | Raw | Outside relocations |
|---|---|---|---:|---:|
| 0x3b2db30 at 0x3b2dbcc, 0x3b2dbed | 0x123a21c, 0x3b50bc0..0x3b516c0 | 0x7ada24 | 2789/2816 | 2788/2788 |
| 0x3b3a5a0 at 0x3b3a61d, 0x3b3a638 | 0x123a31c, 0x3b516c0..0x3b521d1 | 0x7ada74 | 2805/2833 | 2805/2805 |

At +7 the unsigned comparison of rdx minus 7 against 19 rejects lengths
outside 7..26. Each table holds 20 relative offsets. Eight slots lead
directly to +2703. The checker follows both edges of every byte test
from the other slots and requires a constraint on every input byte at
each success store. All 16 names agree in tag order with the relocated
string slice at 0x6472f28. The two readers store the index in byte 1
of the output and 0 or 9 respectively in byte 0. For example genesis
gives 0x0300 and 0x0309. These are internal result words. The JSON
and MessagePack attribution follows the two derived visitor instances,
their distinct error helpers and the calling decoders.

The failure path calls String::from_utf8_lossy through 0x64df640
(0x141ca00), then unknown_variant at 0x45a8fe0 or 0x2f7fef0. Both
helpers independently match outside relocations including both format
strings. Their downstream formatting and custom error calls remain open.
Both cleanup paths reference 0x64df4a0 (0x635de30), with a resume
edge to 0x63f0a50. No vtable operand occurs here. The two GOT targets
and resume stub are checked by address only. No helper credit.

## Implementation and comparison

The locked RE-010-alt-action-deserializers harness supplies dependencies
and src/node115-alt-trading-action-deserialize supplies the Rust type.
The RE-005-i3912-decoders-unit-layouts maps harness uses three codegen
units here with only SpotDeploy retained in Small. This isolates both
visit_bytes instances. Both clean builds reproduce bodies.bin and
comparison.json. Seven four-byte operands per visitor have addend -4,
two PC32 data references, three GOTPCREL and two PLT32. Object CFI and
20-byte LSDAs agree under the repository unwind comparison. The replay
rejects a shortened extent, changed instruction bytes, a shifted table
entry and exchanged names.

## Reproduce

Run from repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. build.sh uses the
offline lockfile, opt-level 3, ThinLTO, overflow checks and saved objects.
Use fresh work paths. The saved log includes the build identities and
replay results. Add --write to the first object check to regenerate.
Only static analysis was performed.

```sh
p=research/work-items/RE-005-i3912-spot-variant-bytes
bash "$p/build.sh" work/spot25a work/spot25depsa
bash "$p/build.sh" work/spot25b work/spot25depsb
python3 -B "$p/check.py" --build work/spot25a
python3 -B "$p/check.py" --build work/spot25b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses check.py --register and make catalogue. The parent
visitors still measure 52003 vs 51810 and 61621 vs 62386 bytes.
Next compare the nested newtype readers in those parents. No caller,
whole-ELF, runtime or gate claim.
