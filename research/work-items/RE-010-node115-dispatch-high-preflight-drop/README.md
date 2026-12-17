# RE-010 · Preflight release in timed and recording dispatch

Action-dispatch #3924. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c3576bc3a5b18dbfaf4e0a6be3b0f2046541f7d3`. Static ELF VAs, exclusive
ends. The comparison covers only the shared cleanup FDE at 0x5626580.

## Evidence

Change types: non-ui

Proof of change: The timed caller 0x55f4d60 and recording caller 0x55f4760
use a preflight result at rsp+0xb0. The timed path tests tags 16 and 15 at
0x55f508e and 0x55f5096, the recording path at 0x55f4a94 and 0x55f4a9c.
Their unwind paths pass that same stack slot at calls 0x55f52bd and
0x55f4d43. The callee at 0x5626580..0x562659b was absent from the registry.

| Tag | Cleanup | Rust interpretation |
| --- | --- | --- |
| 0..14 | Tail to 0x56374e0 with unchanged pointer | Ok(Some(success)) |
| 15 | Return at 0x562659a | Ok(None) |
| 16 | Tail to 0x5630000 with pointer advanced by 16 | Err(error) |

These are inferred names for valid discriminants. The ordinary
[reply destructor](../RE-010-node115-dispatch-switches/reply-release/)
at 0x5620aa0 independently selects the same success and error targets,
with its error at tag 15. Substituting that two-way selector here would
release the wrong variant. The [builder approval investigation](../RE-010-builder-approval-115/)
observed the preflight split. The new comparison explains why only one
branch can skip both payload destructors.

Test results: The compiler-generated drop glue for the nested Rust type
in [release.rs](release.rs) has the complete 27-byte extent, 22 raw-equal
bytes and all 19 non-relocation bytes equal. Two independent links have
identical ELF hashes. Reversing Option and Result produces a 28-byte
selector with tag 16 returning and tag 15 releasing the error.
Swapping just the target branch destinations and changing the low bit
of each target byte separately are all rejected.

Runtime logs: [Offline replay](offline.log) and [records](records.json)
retain the compiler command, hashes, raw [linked body](rebuilt.hex),
inverse control and mismatch offsets. Both .rela.text entries are
R_X86_64_PLT32 against a section symbol. S+A+4 must equal the decoded
destination and the corresponding Drop symbol. The target lacks linker
.rela.text metadata. Its observable kinds are JNE rel32 and JMP rel32,
with fields at +13 and +22. Both destinations must equal the corresponding
plain reply edge and start a verified FDE. No placement is used.

## Reproduce from repository root

Python 3.12, pyelftools 0.33, GNU readelf 2.42 and x86-64 Linux rustc
1.95.0 (59807616e). The probe uses only the sysroot. No captured code or
rebuilt probe is executed.

```sh
python3 research/work-items/RE-010-node115-dispatch-high-preflight-drop/verify.py
python3 -m unittest tests/test_action_dispatch_high_preflight_drop_115.py
```

The Drop methods are opaque ABI witnesses. The field types, the two
downstream implementations, LSDA coverage and whole-component identity
remain open. No gate change. Next check which preflight-producing calls
can unwind after initialization of the result slot.
