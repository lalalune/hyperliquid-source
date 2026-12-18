# RE-002 #3929 · REVM Bytecode Arc cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## One candidate

At the complete FDE `0x5bde820..0x5bde931`, 235 of 273 bytes agree
with the [unlinked compiler section](body.bin) of
`alloc::sync::Arc<T,A>::drop_slow`. All 225 bytes outside the twelve
four-byte RELA fields match. The independently linked executable
also agrees in 235 bytes. The twelve operands remain unresolved.
There is no exact match, no placement and no credit for callers or helpers.
The [records](records.json) retain full differences. The [local record](local.json)
keeps compiler object identities, section names, rlib hashes,
local links and their comparisons. Only one physical section is proposed.

A [probe](probe.rs) preserves `drop_in_place<revm_bytecode::Bytecode>`.
The 16-byte thunk in each compiler build has a GOTPCREL relocation at
+11 against this exact Arc method. In each level-two link the same edge
resolves to that method. In the node, 27 calls across five complete
FDEs reference the same slot at `0x64e4fa8`, resolving to `0x5bde820`.
The [checker](compare.py) verifies decoded calls and a panic location
inside each caller from `z_vendor/revm-bytecode/src/bytecode/mod.rs`.

| Caller | Line and column | Calls |
| --- | --- | ---: |
| `0x3c28a90` | 342, 25 | 3 |
| `0x434d2c0` | 342, 25 | 6 |
| `0x4335cf0`, `0x4336560`, `0x546c330` | 276, 54 | 6 each |

The node function and both local links each contain four references to one
deallocator slot and repeated references to the same invalid Once state
message and Rust panic location in `std/src/sys/sync/once/futex.rs`,
line 91, column 18. The Bytecode attribution is an inference from
the compiler edge, these references and the callers. No specific
node copy of the compiler thunk is asserted. No target operand is
used in compilation or linking.

## Public inputs and controls

Both rlib input sets use public revm-primitives and revm-bytecode
43.0.0 crate archives pinned by the [Wave 3 lock](../RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.lock).
The builds use Rust 1.95.0, std and serde, overflow checks and ThinLTO.
The optimization level varies only for revm-bytecode. The primitives
and probe remain at level three. Applicable licenses include
[Rust](RUST-LICENSE-MIT), [REVM](REVM-LICENSE-MIT) and [Bytes](BYTES-LICENSE-MIT).

| Prerequisites | Bytecode opt-level | Compiler agreement | Outside fields |
| --- | ---: | ---: | ---: |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/w3_alloy25/), Alloy primitives 1.7.3 and Bytes 1.12.2 | 3 and 2 | 228/273 | 218/225 |
| [Wave 2b](../RE-002-node115-thinlto-wave2-census/w2b/), Alloy primitives 1.5.2 and Bytes 1.11.1 | 3 | 256 bytes, wrong length | excluded |
| Wave 2b | 2 | 235/273 | 225/225 |

The earlier Wave 3 compiler section is a separate control. Its body
and RELA descriptors agree with the Wave 3 probe. All seven literal
differences at decimal offsets 20, 21, 24, 25, 27, 28 and 29 occur
in callback argument setup. Wave 3 loads `mov rdi,[rbx+0x48]` at +0x12.
The successful candidate uses `lea rdi,[rbx+0x48]` at +0x1a and an indirect
call at +0x22. This is consistent with the change from passing a mutable
reference to the data field in Bytes 1.11.1 to passing the pointer value
in Bytes 1.12.2. Other inputs also differ, so this does not establish
the original dependency versions or profile. Retain the previous
[41.0.0 lengths](../RE-002-node115-tokio-revm-jump-table/) of 256 and 261
as additional negative observations. Each individual literal flip and
each of twelve field omissions fails comparison.

## Offline replay

Use Python with tar extraction filters, pyelftools 0.33, Capstone 5.0.7,
GNU readelf,
nm, cc and Rust 1.95.0. Use a separate empty target directory per
prerequisite harness so each input glob selects one rlib. Both runs
can reuse the same prerequisite archives and directories. Public crate archives including
both REVM 43.0.0 inputs must be in the local Cargo cache. The build
uses the pinned [ELF reader](../RE-002-node115-tokio-error-vtables/compare.py).

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-revm-bytecode-arc
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=research/work-items/RE-002-node115
triple=x86_64-unknown-linux-gnu
for item in w2:thinlto-wave2-census/w2b w3:thinlto-wave3-census/w3_alloy25; do
    tag=${item%%:*}
    h=$root-${item#*:}
    t=work/bytecode-arc-$tag
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
        --target "$triple" --manifest-path "$h/Cargo.toml" --target-dir "$t"
    d=$t/$triple/release/deps
    for k in a b; do
        python3 -B "$p/build.py" --target-dir "work/bytecode-arc-$tag-$k" \
            --cache "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/index.crates.io-* \
            --alloy-primitives "$d"/liballoy_primitives-*.rlib \
            --serde "$d"/libserde-*.rlib --once-cell "$d"/libonce_cell-*.rlib \
            --bitvec "$d"/libbitvec-*.rlib --tikv-jemallocator "$d"/libtikv_jemallocator-*.rlib
    done
done
for k in a b; do
    python3 -B "$p/compare.py" --target-dir "work/bytecode-arc-w2-$k" --control-dir "work/bytecode-arc-w3-$k" \
        --prior work/bytecode-arc-w3/$triple/release/deps/thinlto_w3_alloy25-*.revm_bytecode-*.revm_bytecode.*-cgu.1.rcgu.o.rcgu.o
done
```

The [build](build.py) verifies public crate archive hashes and uses a
[link driver](capture.py) to retain compiler objects before forwarding
the original arguments to cc. Neither executable nor the node runs.
Add `--strict-local` to require identical build metadata and linked
hashes. Both original roots reproduced the [offline log](offline.log)
and passed strict comparison.
