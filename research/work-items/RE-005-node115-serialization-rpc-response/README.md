# RE-005 #3929 serialization, GossipRpcResponse at 0x2e466b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c52b175bfe. Can an outlined client vector and error reader reproduce the
lower-address response decoder? Static analysis and independent compilation
only. One relocation-qualified window, no identity gate change.

## Evidence

[records.json](records.json) contains the complete disassembly with bytes,
caller instructions, hashes, unwind program, symbols and displacements.
All addresses are ELF virtual addresses. The unwind header selects FDE
0xd9964c, CIE 0xca6ed8, over [0x2e466b0, 0x2e469a9). The zR CIE and 27
CFA program bytes agree. No LSDA. Three direct calls in the 0x26ff210
constructor at 0x26ff308, 0x26ff3b3 and 0x26ff616 reach this entry.
The comparison is unique among same-length FDEs. The larger response
at 0x5aac7c0 in [wave 6](../RE-005-node115-serialization-codec-wave6/)
inlines different work and receives no credit here.

The following paths are observations from the recorded instructions.
Names are inferred from the matched diagnostic strings and prior readers.

* 0x2e466c0 calls 0x2cd79c0. Only return tag 18 reaches the u32 selector.
  Unknown selectors above 2 give error 5, the found value, GossipRpcResponse
  at 0x618058 and range 0..=2 at 0x456bb0. The outer error tag is 5.
* Selector 0 repeats the scalar read at 0x2e46827. The two accepted arms
  call 0x232dae0 (client vector) and 0x2e464f0 (ClientBlocksError).
  The outer tag is 3 with inner 0 or 1. Invalid arms use the 156-byte
  Result type at 0x5f7356 and range 0..=1 at 0x451270.
* Selector 1 calls 0x2dd2980 at 0x2e467ea. The two 16-byte loads cover
  the peer-map payload. The branch on the low byte selects error or tag 4.
* Selector 2 charges one byte in mode 1. MAX fails before the count store.
  The increment at 0x2e4671f persists when old count >= limit. Old count
  limit minus one (positive limit) proceeds. Empty input goes to 0x2e46899
  without consumption. Otherwise it consumes one byte. Zero gives tag 2.
  One calls 0x2ce1730 and forwards the status including the final word
  on success. Tags 2 through 255 give error 5 with the 52-byte Option
  type at 0x5eb225 and range 0..=1. Unused payload bytes remain unspecified.

## Implementation and comparison

[rpc.rs](rpc.rs) and [round.rs](round.rs) adapt MIT wave 5 and 6 readers.
[rebuild.py](rebuild.py) composes the wave 6 decoder traits and container
readers with the addr20-u64-decode varint readers in a temporary directory.
The comparison uses the existing allocator ABI model and a two-Arc client
layout with an unresolved external reader. No linking or execution. The
module boundaries, inlining and probe crate names are hypotheses.

[bodies.bin](bodies.bin) is the unchanged rustc section. 709/761 raw,
709/709 equal outside six PLT32 calls and seven PC32 references, each
four bytes with addend -4. All 13 are zero in the object. Each resolves
at the expected instruction in the node. The five distinct literals agree
byte for byte with the object definitions, including cross-object symbols.
There are no indirect calls, vtable references or other RIP-relative data
in the response. No target placement is applied.

| Direct helper | Compiled / target length | Equal outside RELAs |
| --- | ---: | ---: |
| 0x2ce1730 status | 602 / 602 | 570 / 570 |
| 0x2dd2980 peer map | 599 / 599 | 567 / 567 |
| 0x2e464f0 error | 439 / 439 | 399 / 399 |
| 0x2cd79c0 u32 | 218 / 243 | unequal extents |
| 0x232dae0 vector | 527 / 591 | unequal extents |

These are same-build text checks only. The helper references are recorded
without claiming transitive binding, helper unwind or additional coverage.
No runtime, integrated build, linker layout or whole-ELF identity claim.
Next recover the 591-byte specialization with both concrete Arc drops.

## Reproduce

From repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. Direct rustc builds, no Cargo
dependencies. Edition 2021 except allocator model 2024, opt-level 3,
overflow checks on, v0 symbols, one CGU with embedded bitcode per rlib,
ThinLTO with 16 CGUs for node. [Offline results](offline.log) include
two identical builds, one bit flip per byte, 13 corrupted bindings and
an equal-size 8-CGU negative whose first non-relocation difference is
offset 541. No captured binary or probe is run.

```sh
p=research/work-items/RE-005-node115-serialization-rpc-response
python3 -B "$p/rebuild.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_rpc_response_115
```

To generate the records add `--write`. Registration used
`python3 -B "$p/rebuild.py" --register --controls` then `make catalogue`.
