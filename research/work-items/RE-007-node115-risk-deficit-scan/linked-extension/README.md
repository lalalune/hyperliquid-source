# RE-007 #3916 Risk deficit extension, checked count and cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Original base 2fa41af074379a164f76d22bfc6079c9053df532. Static ELF VAs.
Does the same linked scan preserve the caller and its reserve and drop edges?
The separate RE-007-node115-risk-deficit-rows object matched the caller
after relocation. This tests a different Rust instantiation in the scan ELF.

## Reproduce

Use the parent scan's locked source and the two linked-fold builds, Linux
amd64 rustc 1.95.0 (59807616e), ThinLTO with 13 local CGUs, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Original layout only, from the root with empty build dirs:

```bash
p=research/work-items/RE-007-node115-risk-deficit-scan
bash "$p/linked-fold/build.sh" work/mrscan1 work/mrscan2
python3 -B "$p/linked-fold/scan.py" work/mrscan{1,2}/release/recon | cmp - "$p/linked-fold/result.json"
python3 -B "$p/linked-extension/extend.py" work/mrscan{1,2}/release/recon | cmp - "$p/linked-extension/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest -v tests/test_risk_deficit_rows_115.py
```

## Evidence and comparison

Both linked ELFs agree byte for byte. result.json retains full FDE-bounded
code, placements, symbols, frame records and the caller's 56 raw-equal LSDA
bytes through its type base. No ELF execution. The only code substitutions
are disp32 operands to the listed destinations minus the next PC, using the
rows packet's 16 bindings for the caller. No masks.
Each of the 16 one-byte redirects introduces a further mismatch. The
target GLOB_DAT at 0x64df508 names memcpy. The PLT jump at 0x63f0a50
resolves through JUMP_SLOT 0x64ee178 to _Unwind_Resume. These checks
compare imported names and relocation types, excluding symbol versions.

| ELF VA | raw code | placed code | raw FDE | placed FDE |
|---|---:|---:|---:|---:|
| 0x3d9bdf0 | 796/862 | 858/862 | 146/156 | 156 |
| 0x43bd910 | 130/142 | 142/142 | 37/44 | 44 |
| 0x3d85e60 | 124/132 | 132/132 | 69/76 | 76 |
| 0x45921c0 | 253/257 | 257/257 | 65/72 | 72 |

At offsets 89 and 94 Rust forms rsp+16 in r10 and rsp+48 in r11.
The target swaps those offsets and also reverses the pushed registers
(bytes 148 and 150). Both push +16, +48, r15 in time order before the
call at 0x3d9be89 into 0x3ebf2d0. The stack comparison rejects each
individual low-bit flip of the four differing bytes. This establishes
argument order for this sequence only. The body remains unmatched.

The add at 0x3d9bec2 consumes a node length at +16. No carry loops to
0x3d9beb0. Carry selects the diagnostic at 0x647a740 and the call via
0x64df520. The source path digest, size and accum.rs line 204 column 1
agree. The two reserve calls at 0x3d9c028 and 0x3d9c0ff reach the same
compared function, with alignment 8 and 48-byte elements at the first.
Cleanup at 0x3d9c124 selects vector drop and both 0x3d9c12c and
0x3d9c13b select list drop. These inferred Rust roles follow linked
symbols. All three helpers reject each single-byte flip and each
one-byte binding shift. Five rows tests passed (tests.log ends in exit 0).

## Limits

Four existing dependency windows, zero raw equal, three placed equal,
one unmatched. No new registration or gate. Binding checks test declared
placements, without proving all downstream allocator and import bodies,
CIE identity, full exception semantics or the final image. Next compare
the independent rows build's linked bridge and fold to see whether the
four-byte caller mismatch can be removed while keeping the same callees.

## Independent clean link and layout diagnosis

Rechecked on 39737db2735a9ad765b41f6fac867185eb755537. The earlier
commands require the original physical checkout path. The two preserved
links reproduce both original JSON results. The unchanged extend.py rejects
the second layout at its whole-ELF digest check. The following replay is
specific to the second layout and requires its own full digest. From root
on Linux x86-64, Python 3.12.3, same dependencies as above, use empty dirs.

```bash
p=research/work-items/RE-007-node115-risk-deficit-scan
e=$p/linked-extension
sha256sum -c "$p/MANIFEST.sha256"
bash "$p/linked-fold/build.sh" work/mr25a work/mr25b
python3 -B "$e/metadata.py" work/mr25a/release/recon | cmp - "$e/current.json"
python3 -B "$e/layout.py" work/mr25{a,b}/release/recon | cmp - "$e/layout.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest -v tests/test_risk_deficit_{rows,scan}_115.py
```

original.json and current.json record Cargo fingerprints and ELF sections.
Run metadata.py on the preserved work/mrscan1/release/recon for original.json.
Cargo release opt-level 3, overflow checks, ThinLTO, 13 local and 256 dependency
CGUs, save-temps and v0 symbol mangling agree. Both ELF comments identify
LLD 22.1.2. The recipe has no explicit linker override. Historical linker
argv was not retained. Cargo target, profile, config, compiler and state
fingerprints agree. The other four direct dependencies differ, including
Rayon whose mangled names also differ. Absolute directories are redacted.
The 12 embedded vendor paths have identical sorted suffix hashes but their
project prefixes grew from 18 to 40 bytes. This adds 264 string bytes.
The observed .rodata size grew from 0x9240 to 0x9340. These observations
explain the layout sensitivity without assigning every ELF difference to
path length. Another physical path may produce a third digest.

All eight source starts moved by +0x100, with unchanged extents. In the
bridge, disp32 at +391 now reaches in_worker at 0x42cc0 (was 0x42d40),
while +692 reaches the split message at 0x113d3 (was 0x112c3). Only bytes
391, 392 and 692 changed across the eight raw bodies. The source split
path now has length 113 versus 91 previously and 60 in the node. The
overflow location still agrees. layout.json records the new raw bytes,
edges and FDE bounds. Caller code is reused only after byte equality,
re-resolving all 16 references and comparing the FDE and LSDA bytes.
The seven placed matches, four caller differences and fold FDE length
gap persist. No new raw match or change to the parent verifier. Ten
focused tests including both rebuilds passed in rebuild.log.

The clean mr25a build reproduced both preserved mr24a and mr24b links.
Validation used mr24a and mr25a as the two independent inputs. The commands
above use two fresh directories for replay. link.log includes the two
cross-layout failures, which are expected negative controls.
