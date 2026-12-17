# RE-002 #3929 · Source evidence in eight unregistered node #115 ranges

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 40ccdd65a the eight requested ELF VA intervals contain no registered
window. Which dependencies are directly evidenced, and can these ranges
safely be counted as upstream code?

## Evidence

All 3,221 complete .eh_frame extents in these intervals account for
7,553,967 bytes. The other 23,228 bytes are gaps. Each of 5,331 direct
Location references points to one of 28 slots with z_vendor paths.
None of those sites names a private fork, first-party crate or sysroot.
The scan cannot exclude such code or native libraries.

| Start inclusive | End exclusive | FDEs | Direct evidence and inference |
| --- | --- | ---: | --- |
| 0x1e41c80 | 0x1f9d4b0 | 307 | 1,721 serde_json de/read sites, 104 hashbrown and one primitive-types. 292 bodies also materialize identifier slices. |
| 0x3fd6200 | 0x4124df0 | 275 | Same path set, 1,543 serde_json sites. 264 bodies also materialize identifiers. |
| 0x398c6f1 | 0x3a9f470 | 285 | 355 Serde private deserialization sites, 110 primitive-types. 34 bodies materialize hyperliquidChain or signatureChainId. |
| 0x200e1e8 | 0x211c060 | 242 | Same site counts and 34 such bodies. |
| 0x212b20f | 0x21cf560 | 272 | 254 Serde private deserialization sites. 157 bodies also materialize identifiers including token and dex. |
| 0x2788198 | 0x2823020 | 859 | 509 MessagePack and 347 JSON duplicate-key error calls. |
| 0x56a6e78 | 0x573f4b0 | 132 | 176 Serde private deserialization sites, 66 primitive-types. 20 bodies materialize either chain identifier. |
| 0x372255d | 0x37b9ba0 | 849 | 496 MessagePack and 343 JSON duplicate-key error calls. Six Rayon or rayon-core references also occur in this range. |

The last two duplicate-key clusters contain 1,695 FDEs (1,238,344 bytes)
that pass the exact 13-byte slice to registered Error::custom matches.
The MessagePack destinations are 0x18bdb30 and 0x30466c0, the JSON pair
0x2e322d0 and 0x46f3240. For example, 0x27885f6 loads 0x5f7454 into rdi,
sets esi to 13 and calls 0x2e322d0 at 0x2788602. The calls support a
unique-key visitor hypothesis, consistent with the earlier indexmap-hashbrown
wave 21 census. They do not prove caller ownership.

A further 1,278 FDEs (5,911,458 bytes) combine vendored Locations and
identifier-shaped string slices. At 0x2018cc7 the pointer 0x455a90 and
length 16 form hyperliquidChain. Nearby 0x2018d10 similarly constructs
signatureChainId. These are candidates for application-specific Serde
instantiations. Generic identifiers by themselves are inconclusive.
77 FDEs only have Location evidence and 171 have neither signal.
No byte, identity or first-party credit. Next, distinguish serde_json
revisions via the read.rs:570:9 reference and test concrete visitor types.

## Replay

From repository root on Linux x86-64 with Python 3.12.3 and GNU objdump 2.42.

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-002-node115-deps-wave-islands
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/scan.py"
python3 -m unittest discover -s tests -p test_deps_wave_islands_115.py -v
make reproduce
```

`scan.py --write` regenerates records.json. Each row gives start, exclusive
end, FDE VA, Location pairs [instruction, slot], slices [instruction,
rodata VA, identifier] and calls [LEA VA, rodata VA, callee]. The slot
dictionary records path, line and column. The scan repeats the #3929
panic Location filter on RELATIVE relocations in .data.rel.ro, disassembles
each interval with objdump -dw and checks RIP arithmetic against the ELF.
Only seven-byte 64-bit LEAs qualify. Stack slices require a register-matched
pointer store and immediately adjacent qword length store at the next slot.
Error calls require the corresponding argument register, exact length,
literal and direct E8. Tests mutate the register, stack offset, length and
opcode, and check truncation and the four registered destinations.
Linear disassembly, restricted patterns and inlining limit completeness.
No captured binary execution or compiled-body comparison.
