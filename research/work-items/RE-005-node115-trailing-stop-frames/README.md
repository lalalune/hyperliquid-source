# RE-005 #3912 · Stack recovery in the trailingStop pretty JSON writer

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `517e19eb9a8511a1ccb68766c8cdb9389153a807`. Addresses are ELF
virtual addresses. Offsets below are decimal from the start of each function.

Does the equal-length [enum build](../RE-005-node115-m-action-wire-a/)
recover the same stack at the same PCs? The earlier
[pretty writer](../RE-005-i3912-pretty-trailing-stop/) had a different
retracement representation and price adapter. Here the retracement enum,
six fields, wire test, allocator and compiler settings stay constant.
Only the serialization of `activationPx` varies.

## Evidence

Change types — non-ui. The [build and test log](offline.log) covers two
independent links of each configuration, the Rust output tests and
[regression tests](../../../tests/test_action_wire_trailing_stop_frames_115.py).
The captured ELF was read as data. Only independently built tests ran.

The tagged caller at 0x36b1558 reaches 0x46d4190..0x46d4bfb. CIE
0xca6ed8 and FDE 0xef5cd4 identify a stack frame with no LSDA. The
[comparison log](comparison.log) includes both raw records and the decoded
rule transitions. [frames.json](frames.json) preserves the compiler records
and hashes. The direct Option object reproduces the archived
[2,667 bytes](../RE-005-node115-m-action-wire-a/body.bin). Adding the
borrowed Price adapter to the enum reproduces the earlier
[2,670 bytes](../RE-005-i3912-pretty-trailing-stop/bodies.bin).

| Input | Bytes | First pop | Return | Code after return | FDE byte differing after pointer checks |
| --- | ---: | ---: | ---: | ---: | --- |
| Node #115 | 2,667 | 1690 | 1700 | 1701 | — |
| Direct Option | 2,667 | 1687 | 1697 | 1698 | +52, advance 1673 vs 1676 |
| Price adapter | 2,670 | 1690 | 1700 | 1701 | +12, range 2670 vs 2667 |

The 24-byte CIEs agree. The FDE comparison decodes bytes 4..12 as the
backward CIE distance and relative initial PC and verifies both against
each image. It compares all other bytes directly. The advance starts at
+14 after the prologue. In the direct Option build the writer pointer
is loaded before the activation test. This saves three bytes up to the
epilogue. The extra move preparing the opening quote reserve after the
return accounts for the three bytes regained later. Substituting the
other layout's advance while keeping the correct FDE range fails.

[verify.py](verify.py) follows both arms of conditional branches. It derives
stack depth and save order from the code and checks the canonical frame
address (CFA) at every decoded instruction. At all 48 calls the CFA is
RSP + 128. The six saved registers, 72 local bytes and return address
account for the full depth. The rule returns to RSP + 8 at the return
and RSP + 128 for the out-of-line paths. The three panic destinations
are treated as nonreturning. Other calls assume normal return with the
stack pointer preserved.

The two Rust bodies pair with the target across 95 regions split at
branch destinations, branch ends and the return. The comparison checks
83 local transfers by condition and destination region. It checks the
61 references in order, including the 25 shifted fields for Option and
18 for Price, against the earlier target operands, local callee FDEs,
literals, locations and memcpy import. [links.py](links.py) checks the
object relocations against each link. Symbol comparisons omit compiler
hashes, anonymous label salts and LLVM partition suffixes.

The instruction pairing explicitly checks the differing capacity
comparison, spill loads, cold reserve argument, alignment NOP and
writer loads. Only the activation paths exchange RBX and R14 in the
operand comparison. This relies on the earlier
[pct transfer](../RE-005-i3912-pretty-trailing-stop/pct-transfer/)
and [activation paths](../RE-005-i3912-pretty-trailing-stop/activation-paths/)
analyses, including valid disjoint storage and normal helper contracts.
This is a static comparison. No unwinding was induced. Exact code generation,
linked layout and whole-ELF identity remain open. The raw comparison
retains all 1,133 differences. No new byte window or gate is claimed.

## Reproduce

From the repository root, the archived replay requires Python and the
pinned ELF. The link replay also used rustc 1.95.0, LLVM 22.1.2, the
existing offline Cargo lock, Capstone 5.0.7 and pyelftools 0.33.

```sh
set -euo pipefail
p=research/work-items/RE-005-node115-trailing-stop-frames
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/comparison.log" -
python3 -B -m unittest -v tests/test_action_wire_trailing_stop_frames_115.py

# Use a fresh working directory under work/.
tmp=$(mktemp -d work/frames.XXXXXXXX)
bash research/work-items/RE-005-node115-m-action-wire-a/replay.sh | tee "$tmp/enum.log"
libs=$(awk '/\/serde\/src\/private\/ser.rs$/ {sub("/serde/src/private/ser.rs$", "", $2); print $2}' "$tmp/enum.log")
bash "$p/link.sh" "$libs" "$tmp/links"
python3 -B "$p/links.py" "$tmp/links" | diff -u "$p/frames.json" -
```

The final diff also checks the recorded linked addresses, hashes and
symbol spelling, which can vary with the compiler and linker environment.
