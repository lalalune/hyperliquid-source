# RE-005 #3917 bridge tag 7 native withdrawal invalidation array

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT Rust.

## Reproduce

From repository root on Linux x86-64 with the pinned artifact run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-native-array/run.sh`.
The [offline log](offline.log) records versions, input hashes, FDE bounds,
raw ELF VA bytes, unmasked preimages, large-count arguments and test results.
The script supplies the rustc flags and Cargo profiles, with default linker.
Only the independent Rust runs natively. The static interpreter and harness
come from tools/x86_115.py and RE-011-node115-bridge-request-abi-emulation.
Allocation and libc hooks use synthetic memory. No chain or key input.

## Evidence

Change types: non-ui
Test results: 21 Cargo tests each in debug and release. Opt 0 and 3 each agree on 8504/8504 bytes.
Proof of change: src/node115-bridge-request-abi/src/invalidation.rs and tests/invalidation.rs, exported from src/lib.rs. Previously this crate encoded tag 5. The existing src/bridge logical tag 7 vectors covered final hashes at counts 0, 1 and 3. This adds native snapshot projection, checked clone size and direct pre-hash comparison.
Runtime logs: [offline.log](offline.log)

The signed table entry at 0x7d3724 relative to 0x7d3708 selects
0x4526640 in dispatcher 0x4526230. See RE-001-i3917-bridge-request-dispatcher
for prior code identity. The qword at +8 reaches the tuple at stack +0x168.
At 0x4526679 the count at +32 is shifted by five. Bits 59 and above
or a signed negative product select the error call at 0x45266a1 with
zero and the low product word. At 0x4526b94 zero skips even loading
the pointer. Otherwise +24 supplies two 16-byte loads per iteration.
Capacity at +16 is irrelevant. The ABI call at 0x4526c36 enters
0x44e6c40. Capture RSI/RDX at the update through 0x64e0148 to
0x5cda910 at 0x4526ccc. The first offsets are 96 and 160, followed
by the big endian nonce, length-prefixed label and counted raw words.
Field names are inferred.

## Comparison and limits

14 arrays from 0 through 33 entries produced 8384 ABI bytes. One
count of 2^58 minus one reached the clone allocator (8 size bytes).
Seven larger counts reached the error handler (112 argument bytes).
These last eight are synthetic branch probes only. No huge allocation.
Changing the nonce displacement to +16 and moving the overlapping label
store one byte earlier changed 8 and 9 bytes respectively. Rust also
checks wrong tag, truncated backing, short output and untouched suffix.
Opaque pointer labels differ between harnesses. No output masks.
Resolver and buffer errors are Rust safeguards. No claim over malformed
native objects, later allocation limits, unwinding, hashing, compiled
identity, data closure or full gate. No registration requested.

Base make doctor and make verify passed. make catalogue-check failed at
tools/byte_progress.py:498 with overlapping target windows, including
node115-sysroot-data-63f3c50 and node115-vaults-relro-63f3c50. No shared
registry changes. Next trace the tag 7 token allocation guard inside
0x44e6c40 independently of the dispatcher clone.
