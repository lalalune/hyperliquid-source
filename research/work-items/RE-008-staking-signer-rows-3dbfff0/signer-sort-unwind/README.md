# RE-008 #3928 · Which storage is released on signer-sort unwind?

Staking, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Rust and reference base a8f8686f777098d3d1189f2bedc610f7851de9f4.
Static comparison using the parent MIT projection and Rust 1.95.0
sysroot. The sibling allocation packet stopped at the code sections.

## Reproduce

From the repository root with Python assertions enabled. The sibling
script records versions and digests, compiles twice and disables linking.
No node execution. No production source or dependency changes.

    make fde-index
    p=research/work-items/RE-008-staking-signer-rows-3dbfff0/signer-sort-unwind
    bash "$p/../signer-sort-allocation/replay.sh" "$p/unwind.py" >work/unwind.log
    cmp "$p/offline.log" work/unwind.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d --start-address=0x3bcbaca --stop-address=0x3bcbb02 artifacts/node/115/hl-node

## Observations

ELF VAs, exclusive ends. The three matched bodies select their frame
records through object PC32 references to the exact text symbols. The
call-site tables use ULEB128 offsets and action zero.

* Drift call 0x36f4ec7 lies in 0x36f4ec1..0x36f4ecc. Cleanup enters
  0x36f4f06. The branch at 0x36f4f10 skips deallocation for stack
  storage via the fallthrough to resume. Heap scratch reaches the free
  at 0x36f4f26 and resumes separately.
* Long sort call 0x3bcbabf lies in 0x3bcbab7..0x3bcbac5. Its landing
  pad 0x3bcbaca tests the capacity at rsp+8. Shrink call 0x3bcba79
  lies in 0x3bcba72..0x3bcba7e. Its pad 0x3bcbad9 tests rsp+32 and
  reloads the pointer at rsp+40. Both skip the free on zero and otherwise
  scale by 32 before slot 0x64df4a0. Resume is at 0x3bcbafd.

## Comparison and limits

| Record VA | Raw equal | Placed equal |
| --- | ---: | ---: |
| caller FDE 0x1240b68 | 41 | 52/52 |
| wrapper FDE 0x11fa684 | 65 | 76/76 |
| drift FDE 0xe6afbc | 69 | 76/76 |
| shared CIE 0x103d604 | 28 | 32/32 |
| CIE 0xca6ed8 | 24 | 24/24 |
| caller LSDA 0x2f63ac | 28 | 28/28 |
| wrapper LSDA 0x2be784 | 20 | 20/20 |

Both builds agree on all 308 distinct metadata bytes after placement.
Count the common personality CIE once. Its PC-relative reference reaches
slot 0x64efa28 with RELATIVE addend 0x5cad7b0. FDE CIE distances point
backwards. Text and LSDA use signed offsets from their fields. No masks
or padding removal. The first decoder rejected the caller's two terminal
zeros. Decode the declared 22 call-site bytes and compare all 28 section
bytes. The log includes changed landing-pad decodes, rejected field
and instruction changes and full target and input hex.

Target-derived addresses. No registry addition, runtime panic claim,
personality implementation, original link provenance or gate requested.
Next compare the recursive scratch helper's 88-byte object FDE with its
84-byte target record while retaining the differing extent.
