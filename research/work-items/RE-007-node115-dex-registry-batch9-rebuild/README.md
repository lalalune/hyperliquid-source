# RE-007 #3920 · Rebuild of identity batch 9 on a second host (review finding dex9-7)

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Review finding dex9-7: the [identity batch 9](../RE-007-node115-dex-registry-identity-batch-9/README.md) rebuild had
only its author log. This packet **reproduces** that rebuild on another Linux x86-64 host and pins the object hashes.
It registers and changes no window.

## Command

`bash research/work-items/RE-007-node115-dex-registry-batch9-rebuild/rebuild.sh [WORKDIR]` from the repository root
(default `work/dex9-rebuild`, which git ignores). It needs rustc 1.95.0 for x86-64 Linux and a C toolchain for
`tikv-jemalloc-sys`; every Rust dependency is a vendored path in the harness `Cargo.toml`, so the build is offline.
It builds twice from empty target directories with the batch RUSTFLAGS
(`-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70`, `CARGO_INCREMENTAL=0`), runs
`verify.py --rebuild` on each, and hashes the 16 optimized `alt_state_decode` CGU objects.

## Observations ([offline.log](offline.log))

- rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2, host x86_64-unknown-linux-gnu.
- Both builds: `verified 253 windows 282826 bytes 265087 raw-equal`, the numbers in the batch census.
- The 16 objects are byte-identical across the two clean builds and with two earlier builds in other
  target directories on the same host. Their hashes are in [objects.sha256](objects.sha256).

## Limits

- Both hosts are x86-64 Linux; the recipe still has no `--target` and does not build on other hosts.
- `-import-instr-limit=70` is a tuned flag chosen because it matches (batch README, Limits); it is not known
  to be a flag of the node build. This packet shows reproducibility, not the provenance of that flag.
