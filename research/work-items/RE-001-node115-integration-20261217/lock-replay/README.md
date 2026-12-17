# RE-001 #3929 · Five locked comparisons for node #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision `5e918161e4cad15fe6f0d3c4877db4e83bfda2a8`.
The [original Linux controls](../linux/lock-controls.tsv) blocked standalone
`--locked` tests for these five packages. All five again exited 101 before
generation in each of two fresh archives. Cargo 1.95 generated identical
single-package locks offline. All five then built and tested with `--locked`.
No dependency, manifest or reconstructed source changed.

## What the locked artifacts exercise

The first four parents now use sibling packages. Their ordinary Cargo builds
alone cannot test the four adapters. [compare.py](compare.py) explicitly links
each locked adapter rlib under the import name expected by the existing Rust
parent. Each input-only probe and the normal Cargo debug and release probes
matched the same **92,599 frozen rows** per route and root. These are logical
expectations based on static evidence. Repeats add no cases.

| Child and underlying evidence | Node #115 ELF VAs, exclusive ends | Observed result per root |
| --- | --- | --- |
| [cstring](../../RE-012-command-construction-115/README.md) | CString `0x141e960..0x141eada` and `0x141e170..0x141e251`. Constructor `0x5c94cb0..0x5c95025`, append `0x5c94bb0..0x5c94ca2` | 4,821 matched. Clearing the sticky NUL flag changed 2,288 rows. |
| [counter](../../RE-005-fixed20-record-encoder-115/README.md) | `0x5822b90..0x5822c44` called from fixed20 size owner `0x5967e80..0x5967f61` | 32,266 matched. Charging 19 prefix bytes changed 7,921 rows. |
| [reader](../../RE-005-node115-gossip-rpc-request/README.md) | `0x5821250..0x5821335` and `0x58225c0..0x58226fc` under `0x5aac6a0..0x5aac7b7` | 12,187 matched. Charging 5 for the tag changed 1,206 rows. |
| [scalar](../../RE-005-octet-record-encoder-115/README.md) | `0x5822910..0x5822b90` under octet writer `0x59681d0..0x5968332` | 43,325 matched. Incrementing inputs to the scalar writer changed 20,714 rows. |
| [opaque](../../RE-007-node115-risk-spot-balance-guards/README.md) | Risk callers `0x3bf4fa0..0x3bf511a` and `0x3bf4950..0x3bf4af8`. The second calls the reporter via GOT slot `0x64e4ea8`. | Both bodies and relocation destinations reproduced. Six controls rejected. The reporter remains a placeholder. |

The risk object matched the existing reconstructed bodies before comparison
to #115. The two complete FDEs had 344/378 and 383/424 raw-equal bytes.
All differences fell in 20 four-byte PC32, PLT32 or GOTPCREL fields.
The comparison retained offsets, kinds, addends, resolved addresses and
symbol grouping while ignoring build-specific symbol names. Neither window
was raw-equal. The four logical comparisons used no byte masks.

The [log](results.log) preserves the failures, raw comparison results and
controls. Child tests contributed one test across all five builds. Their
parents contributed 20 tests. Five Python guard tests passed. Static checks
used Capstone 5.0.7, GNU binutils 2.42 and LLVM objdump 18.1.3. Only the
independent Rust and offline analysis ran. The captures never executed.

[SHA-256 pairs](locks.tsv) distinguish default child archives from their
object and metadata members. All five raw objects matched. All five raw
archives differed in `lib.rmeta`, which contained absolute paths. Remapping
the source root at compile time made the five archives byte-identical.
The four explicit comparison probes, their parent rlibs, their stdout and
the risk object were byte-identical across roots. The four ordinary Cargo
parent probe executables still differed despite identical behavior. This
remains a build provenance gap. No full-scope gate or byte credit is requested.

## Replay

From the patched checkout use Bash in an isolated Linux environment with
the pinned capture and toolchain. The recorded test namespaces had only
loopback. `OUT` below is new scratch space. The source revision predates the
five added locks so the same commands also reproduce the negative controls.

```bash
set -euo pipefail
ROOT=$PWD
P=$ROOT/research/work-items/RE-001-node115-integration-20261217/lock-replay
REV=5e918161e4cad15fe6f0d3c4877db4e83bfda2a8
OUT=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 CARGO_TERM_COLOR=never
export RUSTUP_TOOLCHAIN=1.95.0 PYTHONDONTWRITEBYTECODE=1
unset CARGO_TARGET_DIR RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
parts=(node115-command-construction/cstring node115-fixed20-record-encoder/counter
       node115-gossip-rpc-request/reader node115-octet-record-encoder/scalar
       node115-risk-spot-balance-guards/opaque)
for root in alpha beta
do
  cd "$ROOT"
  mkdir -p "$OUT/$root/artifacts/node/115"
  git archive "$REV" -- src/node115-{command-construction,fixed20-record-encoder,gossip-rpc-request,octet-record-encoder,risk-spot-balance-guards,owned-cstring,u64-reader-state,varint-size-state,varint-buffer-writer} \
    research/imported/node115-reader-45e91f8499f1a78460407d235f580c1625f44d1a \
    research/work-items/{RE-012-command-construction-115,RE-005-fixed20-record-encoder-115,RE-005-node115-gossip-rpc-request,RE-005-octet-record-encoder-115,RE-007-node115-risk-spot-balance-guards} \
    tools/{byte_progress,elf_index,fde_extents,gossip_rpc_request,gossip_rpc_request_rust,verify_packets}.py \
    tests/test_risk_spot_balance_guards_115.py | tar xf - -C "$OUT/$root"
  cp artifacts/node/115/hl-node "$OUT/$root/artifacts/node/115/"
  cd "$OUT/$root"
  export CARGO_HOME="$PWD/cargo-home"
  mkdir "$CARGO_HOME"
  for p in "${parts[@]}"
  do
    child="src/$p/Cargo.toml"
    parent="src/${p%/*}/Cargo.toml"
    code=0
    cargo +1.95.0 test -j 2 --offline --locked --manifest-path "$child" 2>before.log || code=$?
    test "$code" = 101
    grep 'cannot create the lock file' before.log
    cargo +1.95.0 generate-lockfile --offline --manifest-path "$child"
    cmp "src/$p/Cargo.lock" "$ROOT/src/$p/Cargo.lock"
    cargo +1.95.0 test -j 2 --offline --locked --manifest-path "$child"
    cargo +1.95.0 build -j 2 --offline --locked --release --manifest-path "$child"
    cargo +1.95.0 test -j 2 --offline --locked --manifest-path "$parent"
    RUSTFLAGS="--remap-path-prefix=$PWD=/node115" cargo +1.95.0 build -j 2 --offline --locked --release --manifest-path "$parent"
    cargo +1.95.0 build -j 2 --offline --locked --manifest-path "$parent"
    RUSTFLAGS="--remap-path-prefix=$PWD=/node115" cargo +1.95.0 build -j 2 --offline --locked --release --lib --target-dir "work/remap/${p##*/}" --manifest-path "$child"
  done
  for key in varint-size-state varint-buffer-writer
  do
    RUSTFLAGS="--remap-path-prefix=$PWD=/node115" cargo +1.95.0 build -j 2 --offline --locked --release --lib --target-dir "work/remap/$key" --manifest-path "src/node115-$key/Cargo.toml"
  done
  python3 -B "$P/compare.py"
done
cd "$OUT/alpha"
for f in work/remap/*/release/lib*.rlib work/adapters/*/original/{probe,stdout,lib*.rlib} work/adapters/recon.o
do
  cmp "$f" "$OUT/beta/$f"
done
for packet in RE-012-command-construction-115 RE-005-fixed20-record-encoder-115 RE-005-octet-record-encoder-115
do
  python3 -B "research/work-items/$packet/verify.py"
done
python3 -B tools/gossip_rpc_request.py
python3 -B research/work-items/RE-007-node115-risk-spot-balance-guards/verify.py --rebuild --report
python3 -B tests/test_risk_spot_balance_guards_115.py -v
python3 -B tools/verify_packets.py
```

The next build question is which parent dependency identifiers cause the
remaining ordinary Cargo executable differences across checkout paths.
