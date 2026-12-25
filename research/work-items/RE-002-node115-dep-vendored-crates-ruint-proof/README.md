# RE-002 #3929 · U256 modular addition overflow in node #115

Linux x86-64 target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Candidate for coordinator registration at ELF VA **[0x43c1f50, 0x43c389d)**,
6,477 bytes from [linked-code.bin](linked-code.bin) offset zero, SHA-256
`9b589ae93f401dbf302337a6315cdad1b25cde8f2a80df75378f1bf4f3d0fe1d`.
No overlapping window in byte-coverage.json at b3b10d3320b947977cca9ec9976dc908d6097ad4.
This resolves the open routine and third location run in the
[division comparison](../RE-002-node115-ruint-div-link/README.md).
No registry or gate changes.

## Observations

The [log](offline.log) records the raw symbol, hashes and every fixup.
The vendor inventory's 11 source suffixes agree with the ELF and the build
provenance count and first file offset 0x433a50. Both leave the version open.
The public 1.20.0 crate records revision 0fccc1071272affc25d50887c24a9f9a97b746f4.
The probe uses its unmodified source with no optional features, ruint-macro
1.2.1 and rustc 1.95.0, optimized with overflow checks and 16 driver codegen
units under ThinLTO. See [build commands](replay.sh) and upstream
[ruint](../RE-002-node115-ruint-div-link/RUINT-LICENSE-MIT) and
[Rust](../RE-002-node115-ruint-div-link/RUST-LICENSE-MIT) notices.

Calling add_mod instantiates div_rem_bits_plus_one in src/modular.rs.
The compiler section agrees at 6,333 bytes before placement. The verifier
uses the earlier hash-pinned comparison for helper slots and three candidate
runs, independently checks the old 0x144dde0 body hash, ELF imports and
RELATIVE pointers, and compares the compiled 512-byte reciprocal table.
For 13 PC32 fields it follows the object location pointer to the source path,
line and column and checks all three target records. Code order predicts
run three starting at 0x6487778. For 23 GOTPCREL fields it uses symbol
placements including the table slot 0x64dfa58. Each field is S + A - P
with A = -4. No displacement comes from the candidate body. The first
two runs each leave 39 wrong bytes. Run three matches without masks or
unresolved code relocations. Flipping bit zero at +0x1cb in a target copy
fails the same byte comparison. A preliminary non-LTO lib build produced
a 6,240-byte helper and failed the size test.

## Native callers and limits

The verifier reads four .eh_frame records using the indexed common CIE and
signed PC-relative starts, decodes the full intervals and checks local direct
jump boundaries. Of 176 helper jumps, two tail transfers use memset, one
through the GOT and one via r13 copied to rax. A .text scan for FF 15
references to slot 0x64e6f50 finds the following three decoded calls.
All three callers also call 0x144dde0 through slot 0x64dfb80.

| Caller | Ordinary division call | Extended call | Fifth limb set to 1 |
|---|---|---|---|
| 0x29fe430 | 0x29fe4fc | 0x29fe567 | rsp+32 |
| 0x43c38a0 | 0x43c396c | 0x43c39d7 | rsp+32 |
| 0x546b020 | 0x546b134 | 0x546b192 | rsp+64 |

At 0x43c38f8 and 0x43c3901 the high-word carry branches converge at
0x43c39a3. The caller passes rsp in rdi and the modulus pointer in rsi,
then reads 32 bytes back through r14. This supports a five-limb sum reduced
by a four-limb modulus, consistent with the public U256 overflow path.
The probe wrapper is 308 bytes versus 343, 343 and 429. Caller identity,
surrounding private logic, other call forms, runtime bindings, exact Cargo
graph, compiler settings and any local fork remain open. The panic names
depend on prior placements. No caller, data, helper dependency or runtime
coverage is added to the candidate.

## Offline replay

From repository root on Linux AMD64 with rustc +1.95.0, GNU nm, Python 3.12,
pyelftools 0.32 and Capstone 5.0.7. Use the cached macro crate or set
MACRO_CRATE to its archive path. Both source archives are digest checked.
The build runs in ignored work/. Neither the probe nor node is executed.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-ruint-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh" >work/ruint-plus.log
cmp "$p/offline.log" work/ruint-plus.log
```

The initial archive was generated with `bash "$p/replay.sh" --emit` after
the unmasked comparison. Default replay checks the archived bytes.
