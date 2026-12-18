# RE-008 #3928 · PendingWithdrawals in CStaking JSON

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the open reader at index 18 in the
[map dispatch trace](../RE-001-node115-staking-map-closure/).
That packet records 4579 and 5353 byte candidates for this 5146-byte
FDE. Here one vendored serde_json specialization is registered under
staking. No callee, twin or first-party gate credit.

## ELF evidence

FDE 0x10c3474 covers [0x1ea05e0, 0x1ea19fa). Calls at 0x1d71912 in
0x1d718d0 and 0x1d7aaba in 0x1d793e0 enter this reader. The description
at 0x64222f8 points to "struct PendingWithdrawals with 2 elements".
The Expected table at 0x6424fb0 has a method at +24 resolving to
0x2773350, which references "struct PendingWithdrawals" at 0x79d0c6.
The two keys at 0x5d4c48 and 0x5d4c4d are queue and
user_to_total_withdrawal. The constant at 0x454cf0 contains the last
eight bytes of the longer name plus eight zero bytes.

The following offsets are relative to the reader. Symbols are inferred
from the matching caller and the object relocations. Inner Rust type
identities remain provisional.

| Sites | Target | Compiled role |
|---|---|---|
| +0x36f, +0x8f6 | 0x2d6ffa0 | User to TotalWithdrawal map reader |
| +0x435, +0x4ec | 0x2d8b410 | Time to vector of Withdrawal map reader |
| +0x3e7, +0x79b | 0x246e590 | Drop user totals tree |
| +0x974, +0x9a6, +0xe4d, +0xe76 | 0x2445e60 | Queue iterator dying_next |
| +0xae4 | 0x1db4530 | Drop both fields |
| +0xcd4, +0xf81 | 0x246edb0, 0x2501b10 | Queue tree and deque cleanup |
| +0x12b1, +0x1345, +0x1407 | 0x1d9e3a0 | Drop queue map |
| +0x1360, +0x1375, +0x138a, +0x139c | 0x1d9b650 | Result cleanup |

## Comparison and limits

Two fresh builds of the locked [state model](../RE-008-alt-state-type-decoders/)
use four code generation units for the library, ThinLTO import limit
89 for the final crate and the [EpochState default](../RE-008-staking-epoch-json/).
With eight units the same symbol is 5242 bytes and carries one user
totals tree drop call instead of two. The census preserves that
control body and its direct references. Production flags are unknown.

4790 of 5146 bytes agree raw. All 4766 bytes outside the 95 four-byte
compiler relocation fields agree. Each field corresponds to a decoded
direct call or RIP-relative operand. The verifier checks destinations,
places the observed displacements, tests a one-bit change at every
placed position and rejects truncation, either one-byte boundary shift,
each omitted mask and a non-field mutation. A masked flip escapes the
masked check but fails placement. There is only one FDE of this length.
CFI and the LSDA at 0x1d7098 agree. The four register calls and three
loads of allocator slot 0x64df4a0 are checked separately.

Of 26 object-backed helper destinations, 23 agree outside their own
fields. This build misses peek_error at 0x1d75420 (207 vs 102) and
the two map readers at 0x2d6ffa0 (2324 vs 1736) and 0x2d8b410
(2630 vs 1809). The read.rs descriptor at 0x64229e8 again has line
597 vs 570. Full register flow, transitive callees, vtable linkage,
allocator and personality linkage, original types and behavior remain
open. Reusing target placement does not prove linked ELF identity.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, LLVM
22.1.2, Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use fresh
output names. The dummy linker keeps this a compile-only probe.

~~~sh
p=research/work-items/RE-008-staking-pending-json
bash "$p/build.sh" q28a
bash "$p/build.sh" q28b
bash "$p/build.sh" q28c 8
python3 -B "$p/verify.py" work/json5/q28{a,b,c} >work/pending28.log
cmp "$p/offline.log" work/pending28.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1ea05e0 --stop-address=0x1ea19fa artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate census.json and bodies.bin.
Run `python3 -B "$p/register.py"` and `make catalogue` for registration.
