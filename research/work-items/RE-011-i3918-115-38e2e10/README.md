# RE-011 #3918 · EVM margin result at 0x38e2e10

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT.
Does a standalone Rust encoder reproduce the output stores on the successful allocation path?

## Reproduce

From this packet under research/work-items, with Python 3, Capstone 5.0.7,
GNU objcopy and rustc 1.95.0 with x86_64-unknown-linux-gnu installed on PATH,
run the following on the offline host. The recorded host was macOS arm64.

```sh
shasum -a 256 -c MANIFEST.sha256
python3 -I replay.py
```

An optional repository root argument supports staged review. The script streams
the artifact digest, checks the FDE, disassembles one range and compiles
`rustc --target x86_64-unknown-linux-gnu --crate-type lib --emit=obj -O result.rs`
twice with temporary output paths. No linking, Cargo dependencies or target
execution. Both complete extracted sections and the original slice appear
as raw instruction records with hashes in comparison.log. Tool version
headers can vary.

## Observations

The FDE at .eh_frame+0x578a70 (section file offset 0xca6ed8, CIE +0x39672c)
covers ELF VA [0x38e2e10,0x38e35f0). File offsets in .text equal VA minus
0x1000. The RE-011-i3918-evm-function-inventory-115 row records a dex-registry
location lead. There was no registered body at this start in the reference.
The RE-011-node115-evm-binary-inventory README associates the pair of omitted
handlers with 0x802 and 0x810. src/evm/src/address_reads.rs names 0x080f for
this address. The 20-byte big-endian selector at 0x646e6e0 is 0x080f.
Its R_X86_64_RELATIVE entry at 0x646e6f8 selects 0x38e2e10. The next
selector, 0x0810 at 0x646e700, instead selects 0x38e3cf0 via 0x646e718.
Replay checks these two slots and their symbol-zero relocation entries.
This corrects the selector attribution without deciding component ownership.

At 0x38e3172 RDI points to rsp+0x10 before the indirect call at 0x38e3184.
The four subsequent qword loads at rsp+0x10/18/20/28 feed r15, r12, a spill
at rsp+0xe0, and rbp. The successful 0x80 allocation supplies r14. The
separate 0x20 allocation supplies rax for a separate store of 0x80 at 0x38e31f6.
For [0x38e31d4,0x38e327c) replay tracks every r14 store. In ascending
output order the payload offsets are 24, 56, 88 and 120. All four payloads
reverse the input bytes. The first and last high bytes determine 24 copies
of their sign masks through SAR, byte replication by multiplication and
SIMD shuffles. Middle prefixes are zero.

## Comparison and limits

The existing Rust callback describes the tuple. This test adds a compiled
store comparison. Both candidates in result.rs are independent experiments.
The C ABI supplies the output and four values in rdi, rsi, rdx, rcx, r8.
Replay assumes the observed spill survives the calls and the allocations
are distinct. It maps input bytes to symbolic labels, tracks sign masks
and compares final expressions plus ordered (offset, width) pairs.

| Candidate | Section bytes | Equal output expressions | Bytes written | Exact 12-store order and widths |
| --- | ---: | ---: | ---: | --- |
| baseline | 144 | 128/128 | 136 | no |
| encode | 153 | 128/128 | 128 | yes |

Baseline overwrites offsets 56 through 63. Per-word filling removes that
overlap. Omitting the first swap loses eight matches and omitting the final
sign shift loses 24. A shifted store and reordered stores fail the schedule
check. Sixteen combinations exercise both signed extremes, zero and minus
one with high-bit-set middle values.

This is a static data-flow comparison under the recorded instruction forms.
There are no byte masks or aligned body claims. Registers, scheduling,
the spill and metadata distinguish the target from both standalone sections.
No helper identity, relocation, vtable, allocation failure, gas path, whole
ELF or gate credit. Next compare the surrounding success-result descriptor
stores with a separately validated layout.
