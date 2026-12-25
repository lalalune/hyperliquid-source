# RE-001 #3906 Foundation paired interval query

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3ec973d625a1aced38545d4d46000651ed099323 accepted a supplied interval.
This adds its two-source reduction in src/node115-billion-remainder/lib.rs.
The revision-specific source digest and tool versions are in tests.log.

## Evidence

offline.log records ELF VAs, CIE-linked FDE headers, body hashes, all
four direct calls from 0x6367e60 and every instruction in [0x63c0450,
0x63c049f). RDI is preserved for the second call. Relative to incoming
RSI, the first indirect call uses slot +0x48 and argument +0x18. Zero
returns immediately. Otherwise a nonzero byte at +0x10 enables slot
+0xf3e0 with argument +0xf3b0. CMP and CMOVA select the smaller unsigned
word. Names and native utility ownership are inferred from these wait
sites. No assertion of the callback identities.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools
0.32 installed (local package directory work/i39libs or site packages),
run the following. The script uses locked offline Cargo and rustc 1.95.0
edition 2021 -O for the independent probe. Only local Rust runs.

```sh
p=research/work-items/RE-001-node115-part-foundation-30-proof/interval-pair
bash "$p/check.sh" interval-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The static interpreter projects register data flow with synthetic pointers
and supplied callback returns. It ignores frame saves/restores and assumes
normal SysV returns. All 256/256 combinations agreed on result, byte read
and second invocation. Each single-bit change to JNE, JE or CMOVA caused
a differential mismatch. Ten Rust and ten Python tests passed along with
the three earlier replays. tests.log omits absolute checkout prefixes.
No compiled byte comparison, masks, two-build, relocation or whole ELF
claim. No registration or gate requested. Next resolve which entries
reach these four calls and when the wake flag suppresses other work.
