# RE-012 #3921 — extraAgents reader at 0x2b7c650

Component `info-api`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`. MIT. Static comparison
and synthetic Rust tests only. No captured code ran.

## Evidence

The [earlier reader experiment](../RE-012-node115-m-info-api-a/README.md)
established two calls at ELF VAs `0x2a4f6d1` and `0x2a4f80c`, and a
263-byte Rust candidate for the 262-byte range
`0x2b7c650..0x2b7c756` (FDE `0x1186110`). Its overflow branch skipped to
the end of the function, unlike the target. The [raw replay](offline.log)
retains both new bodies in hex, full-input and function hashes, relocation
symbols, destinations and mismatches.

## Implementation and comparison

The replay checks the previous source hash and rebuilds it unchanged,
including its original 263-byte negative result. Two standard Rust
`cold_path` hints change the block layout in a temporary copy, on the
missing-owner arm and after the capacity check. These are compiler
experiments, especially the counterintuitive second hint. They are not
estimates of request frequency or proposed production optimizations.
No target bytes, assembly or patched operands enter the compilation.

Two independent builds give the same 262-byte STT_FUNC. **228/262** bytes
agree raw. All seven 4-byte call fields are actual ELF relocations with
addend -4. PLT32 fields at +0x19, +0xcd, +0xfa and +0x102 map respectively
to the owner lookup, fold, cleanup and unwind PLT. GOTPCREL at +0x40 and
+0x87 resolve to the failure slot and +0x71 to the allocation slot. The
checker validates all seven destinations, with the earlier packet as the
role map. **Six bytes remain different** outside those fields. At +0x24,
+0x28, +0x6b, +0x77, +0x84 and +0x94 the encodings assign the row count
and preserved allocation size to R12/R15 in the opposite order. A separate
instruction diagnostic exchanges the two register names in the decoded
body between +0x22 and +0xe2, preserving save and restore instructions.
This diagnostic earns no matching credit. No register mask is proposed.

## Reproduce

Darwin arm64, rustc 1.95.0 (59807616e, LLVM 22.1.2) with
`x86_64-unknown-linux-gnu`, Python 3.12.14, Capstone 5.0.7 and pyelftools
0.33. Run from repository root with the existing FDE index.

~~~sh
p=research/work-items/RE-012-i3921-pair23-A-reader
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff - "$p/offline.log"
~~~

The script invokes `rustc +1.95.0 --target=x86_64-unknown-linux-gnu -O --edition=2015 --crate-type=lib --emit=obj` on the baseline and both candidates
and `rustc +1.95.0 -O --edition=2015 --test` for host-only synthetic cases.
No Cargo dependencies or linked production functions are used.

## Results and limitations

One complete FDE compared, zero matched windows. Five host fixture tests
pass for missing owner, empty and nonempty hits, allocation failure and
unwind. Six deliberate mutations in private copies were rejected, including
a direct call, GOT target, register operands and conditional jump. The
helpers are still ABI stand-ins, and exception metadata remains unverified.
No registry or gate change. Next test whether inlining the real row fold
and allocation boundary can recover the register assignment without hints.
