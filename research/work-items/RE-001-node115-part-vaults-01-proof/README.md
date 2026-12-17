# RE-001 #3925 vault identity guard output on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `e32cc41f1576485e55ccdba707da6d3eed46713e` with this change.
The only Rust unit in src/node115-vault-identity-guards is src/lib.rs.
Cargo.lock contains the crate alone. Its evaluate_prelude previously returned
an abstract decision. The new apply_prelude binds the raw context offsets
and sparse output to that decision without adding dependencies.

## Observations

The replay decodes the two .eh_frame records with their shared zPLR CIE
and checks contiguous disassembly. In constructor [0x44ae320,0x44ae805),
the call starts at 0x44ae5ad. The 0x44ae5af site listed in
RE-007-node115-vaults-identity-batch-2 is the displacement inside this call.
RDI is rsp+0x180 and RSI is rsp+0xc8. The RIP slot 0x64e7bb0 has a
RELATIVE relocation to 0x44ae810. The caller compares the output qword
to 0x8000000000000019 and branches away on inequality.

In [0x44ae810,0x44af2e1), the first comparison requires a full qword
equal to one. The policy check tests byte +0xb5 for zero. The two SIMD
sequences compare incoming bytes to +0xa0..+0xb3 inclusive. The four
tail lanes combine with the first four prefix lanes. Each mismatch writes
a word at +16 (0x16 first, 0x17 second) then jumps to 0x44aef30.
That block writes the head and jumps to the return at 0x44aeffe.
No store touches +8..+15. Continuation reaches 0x44ae8b2 before the
0x44ae909 call to 0x44a9430. This independently checks the earlier
RE-001-node115-vault-entry-guards interpretation.

## Comparison and limits

In the optimized apply_prelude section, [0x5b,0x68) matches
[0x44aef30,0x44aef3d) exactly, 13 bytes without masking or relocation.
This is a candidate fragment for the coordinator. The first 41 built
bytes match 37 bytes at each of 0x44ae833 and 0x44ae877. Four ModRM
bytes differ (RDX/RSI versus RBX/RBP). The log preserves every difference.
LLVM shares one eager comparison and chooses different branches and
reason stores. There is no complete FDE match or gate change.

The safe API assumes initialized, disjoint storage. Boolean continuation
is a modeling choice. Read timing, source type names, later helpers,
other callers, full admission and whole-ELF equivalence remain open.
Only project Rust executes. The oracle uses the checked static branches,
lane mask and extracted store immediates. Five raw modes including
0x100000001 cross all 256 policies with equality and all 160 single-bit
changes. The adjacent byte +0xb4 is the policy complement. All 18 output
bytes and continuation agree for 206080 vectors. Changing the compiled
incoming tail displacement from 16 to 17 in memory fails comparison.

## Evidence

Change types: non-ui
Test results: six crate tests passed. Replay commands from repository root follow.
Proof of change: the raw API preserves eight inactive bytes on rejection and all bytes on continuation.
Runtime logs: offline.log contains the target slices, compiled section, comparison and vector counts.

```sh
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-vault-identity-guards/Cargo.toml
p=research/work-items/RE-001-node115-part-vaults-01-proof
python3 "$p/verify.py" >work/vreplay
diff -u "$p/offline.log" work/vreplay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
