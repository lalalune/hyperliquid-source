# RE-008 · Consensus proposer fallback scratch sort

Issue #3926. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source commit 22c136c024d583586506aed02c782544d0a8651d. Static ELF
comparison only. No captured program or release harness execution.

## Evidence

Change types: non-ui

Proof of change: This packet connects the two fallback quicksort paths
from the [proposer pivots packet](../RE-008-node115-consensus-high-proposer-pivots/README.md)
to their common scratch sort. The previously unregistered target FDE at
`[0x54011a0,0x5401781)` is 1,505 bytes. The two E8 calls at 0x4e937af
and 0x4ea62df are in that packet's indexed paths from 0x595cb30.
All coordinates are ELF virtual addresses. The independently built Rust
core small_sort_general_with_scratch STT_FUNC at 0x329a0 has the same
size and its own complete FDE. There are 1,464 raw-equal bytes and
1,461/1,461 equal non-relocation bytes. This is one Rust core dependency
window. The four-row callee is already counted elsewhere.

The inferred order is descending unsigned count followed by descending
20-byte key. Both four-row calls in the scratch sort land on the same
specialization. The verifier checks the complete child body against
0x53df410 with the pivot packet's field census. The 444-byte excerpt
from this build is retained in sort4.bin, including all five original
memcmp displacements. Only the scratch function is in bodies.bin.

| Field offsets | Kind in .rela.text | Rebuilt destination | #115 destination |
| --- | --- | --- | --- |
| 104, 115 | PLT32 via .text section addend | sort4_stable at 0x31a50 | 0x53df410 |
| 367, 501, 784, 915, 1195, 1297 | GOTPCREL | memcmp@GLIBC_2.2.5 slot 0xbb0c8 | 0x64dfb50 |
| 1467 | GOTPCREL | panic_on_ord_violation slot 0xbaf30 | 0x64dfb58 |
| 1493 | GOTPCREL | memcpy@GLIBC_2.14 slot 0xbada0 | 0x64df508 |
| 1501 | PLT32 | _Unwind_Resume@GCC_3.0 PLT 0xb2720 | 0x63f0a50 |

Each listed field is four bytes. The linked call form, displacement,
and destination are checked in both images. ELF static relocation records
exist in the rebuild. For the stripped node, E8 and FF 15 operands,
the PLT stub, GLOB_DAT, RELATIVE and JUMP_SLOT writers determine the
corresponding routes. The two section addends are validated against the
compiled sort4 symbol. The panic slot's RELATIVE writer points to the
existing node115-std-1686060 [sysroot identification](../RE-002-node115-sysroot-call-link/linked-comparison.json).
The unwind jump slots are 0xbb538 and 0x64ee178. No displacements were
placed or copied into the compiled source. See records.json for raw
target bytes, hashes and difference offsets.

Test results: Two fresh offline locked builds gave identical excerpts,
relocations and destinations. All 3,010 one-bit mutations at individual
byte positions across both bodies were rejected. Additional tests
change relocation kinds, callee names, resolved destinations and the
four-row child bytes.

Runtime logs: [Offline verification](offline.log). Reproduce on Linux
x86-64 with Python 3.12.3, GNU binutils 2.42, a C build toolchain and rustup.

```sh
P=research/work-items/RE-008-node115-consensus-high-proposer-scratch
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_high_proposer_scratch_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The [committed Rust source and vendored lock](../RE-008-node115-consensus-high-proposer-order/harness)
are reused directly. The verifier runs
`cargo +1.95.0 rustc --release --offline --locked -- -C link-arg=-Wl,--emit-relocs`
in that harness twice, with separate empty Cargo homes and build directories.
Edition 2021, opt-level 3, ThinLTO, overflow checks and tikv-jemallocator
0.6.0 are unchanged. Link layout differences can change the raw hashes.

## Limits

This match establishes the selected scratch sort and call destinations.
It does not cover the complete larger-array sorting algorithm, dynamic libc,
panic or unwind implementations, exception tables or the consensus gate.
The event scratch specialization at 0x54223a0 remains unmatched. A prior
2,197-byte candidate differed at 339 positions before relocation checking.
