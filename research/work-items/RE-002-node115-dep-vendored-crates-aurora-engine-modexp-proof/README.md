# RE-002 #3929 · Aurora source and default provider dispatch

Linux AMD64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis checkout `60903ab09f9b391b119211d42f43c56793bb2669`. All addresses below are ELF virtual addresses except file offsets explicitly marked. The bounded question is whether the three precompile runners can reach the published Aurora entry via the default provider.

## Static observations

The vendor inventory and build provenance agree with the two .rodata file offsets 0x4376bc and 0x4386e1 for arith.rs and mpnat.rs. Neither gives a version. There is no literal z_forks/aurora-engine-modexp/ in the ELF. The [earlier link](../RE-002-node115-aurora-modexp-link/README.md) includes an unrelated ark-ff body. Rechecking just Aurora against its linked artifact gives 11 complete FDEs and 14,330 equal bytes. This reuses the previous link result without repeating its ThinLTO build.

The runner names follow the catalogue. Each reachable fast path reads the provider through GOT 0x64ec358 (RELATIVE to writable 0x64fe3d8, initial words 0, 0, state 3). Each slow path calls 0x5bee2d3 then rejoins the dispatch block.

| Runner | Start | Load method | Call rax |
|---|---|---|---|
| Berlin | 0x5c09890 | 0x5c09e2e | 0x5c09e3c |
| Byzantium | 0x5c0a010 | 0x5c0a592 | 0x5c0a5a8 |
| Osaka | 0x5c0b080 | 0x5c0b5c2 | 0x5c0b5d2 |

The once adapter loads 0x64c0088 into rcx. Its +24 and +32 RELATIVE entries identify 0x5bee500 and 0x5bee2a0. Both have a path storing 0x64bff60 at object +8, consistent with the [Blake2 provider finding](../RE-021-blake2b-lookup-115/README.md). The runners load receiver and table at +0 and +8. Here the +0x50 method at 0x64bffb0 resolves to 0x5bed650. The call at 0x5bed679 uses GOT 0x64dfc80, relocated to Aurora 0x1462150. The adapter skips the receiver, forwards three slice pairs, supplies output +8 and writes zero at output +0 after return.

## Source experiment and limits

The sv2 lock pins revm-precompile 36.0.3 and aurora-engine-modexp 1.2.0. The archive checksums are in [offline.txt](offline.txt). The former's src/interface.rs lines 249–253 and src/modexp.rs lines 139–142 and 256–259 support a non-GMP default implementation. The verifier builds the latter's CC0-1.0 source directly with std, without Cargo tests or bench code. The MIT adapter here uses String as an ABI stand-in for the error payload. One emitted GOTPCREL field linked by symbol and unique RELATIVE slot gives 63/63 exact bytes with no masks. This demonstrates why the bytes alone cannot distinguish the concrete error type or revm release.

The standalone Aurora entry is 374 versus 356 bytes. Its four PLT32 calls agree in position and symbol with two from_big_endian calls, modpow and to_big_endian using the prior helper map. After linking these four, the first difference at +0x4e is a local conditional branch displacement (0x92 versus 0x89). Seven fields remain unresolved in that object. This excludes that standalone build as an exact entry match. It does not establish a source change.

The verifier parses actual .eh_frame records at indexed offsets and walks ordinary direct branches with calls falling through. It does not model unwinding, prove the internals of once initialization, exclude replacement providers or show runtime selection. Private edits, original features and graph remain open. No new byte credit or registerable window. The adapter already has ID node115-vendor-5bed650. The three dispatch edges are additional evidence.

## Offline replay

From the checkout root with Python 3.12.3, indexed FDEs and the tools listed in the log, cache the two pinned public inputs once if absent.

```sh
curl -fsSL https://static.crates.io/crates/aurora-engine-modexp/aurora-engine-modexp-1.2.0.crate -o work/aur.crate
curl -fsSL https://static.crates.io/crates/revm-precompile/revm-precompile-36.0.3.crate -o work/revm.crate
```

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-aurora-engine-modexp-proof
python3 -B "$p/verify.py" >work/aur-output
diff -u "$p/offline.txt" work/aur-output
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Controls mutate each method displacement to +0x58 and flip a bit in the actual adapter call displacement in memory. No captured code runs. Exact compiler arguments and linker arithmetic are in verify.py.
