# RE-012 #3911 | Reporting-enabled TCP getter placement

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base 593b0f0eb84d180e4c1f5194af94517d2edc3015. Static ELF VAs.

## Evidence

- Change types: non-ui
- Test results: Two clean locked builds and [replays](offline.log) agree. Python 3.12.3 and rustc 1.95.0 (59807616e, LLVM 22.1.2). Existing cfg and lifetime warnings.
- Proof of change: [Results](results.json) retain raw target bytes, FDE offsets, edges, symbol bindings, alternatives and every placement trial. All 75 operand shifts and 2,079 single-byte mutations fail.
- Runtime logs: [Offline comparisons](offline.log). No captured execution.

## Reproduce

Run at repository root with cached packages. Use fresh directories.

```bash
K=research/work-items/RE-012-node115-registry-keys
R=research/work-items/RE-012-node115-tcp-reports
for d in work/g3911a work/g3911b; do
  export CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps CARGO_BUILD_JOBS=3
  cargo +1.95.0 build --manifest-path "$R/Cargo.toml" --release --offline --locked
  cargo +1.95.0 rustc --manifest-path "$K/Cargo.toml" --release --offline --locked -- -Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205
done
p=$K/getter-placement
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Comparison and limits

The [constructor](../../RE-012-node115-client-deadlines/connector-children/)
calls traffic at 0x4784d1c and 0x4784d30 and compression at 0x4784d41
and 0x4784d55. Its no-report build produced 956 and 936 bytes. Recheck
the four calls and the two downstream entry calls against the image.
Use the [existing probe pair](../README.md) and require identical raw
compiler sections and relocation tuples. Assign #115 addresses by symbol,
task then registry table order and the fixed parent layout. Write signed
S+A-P fields into zero slots. Recheck all bindings including object data
and dynamic relocations. No masks. Each row has one hit across all
same-length text FDEs.

| Proposed transport upgrade | Probe | Raw equal | Placed equal | Decoded placed.hex offset | Trials |
|---|---|---:|---:|---:|---:|
| node115-fp-tcp-4781450 | tcp-reports | 906 | 1058/1058 | 0 | 8 |
| node115-fp-tcp-4785a10 | getters | 873 | 1021/1021 | 1058 | 10 |

Replace existing masked comparisons only. Neither probe places both
getters together. The other traffic section measures 1055 and the other
compression section 1024. Source and lockfiles unchanged. Original link
layout recovery, initializer and callback code, reporter polls and outer
reconnect remain separate. No gate change. Next compare the eight once
methods reached through the four tables.
