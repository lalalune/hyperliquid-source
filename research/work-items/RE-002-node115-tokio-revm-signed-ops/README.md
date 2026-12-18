# RE-002 #3929 · REVM signed comparisons and shifts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Results

The [compiler sections](bodies.bin) match 15 complete node FDEs
byte for byte, 4,866 of 4,866 bytes. Those sections have no relocation
fields. The three separate SIGNEXTEND candidates agree on 1,083 of
1,107 bytes, including every byte outside six unresolved fields.
They remain unplaced. The [records](records.json) include full
differences, offsets, source and target hashes, table references
and controls. The [local record](local.json) preserves the distinct
objects, symbols, section names, RELA descriptors and library hashes.

| Opcode | Function | Group A | Group B | Group C |
| --- | --- | --- | --- | --- |
| 0x12 | SLT | `0x2998e00` | `0x4335200` | `0x546ba50` |
| 0x13 | SGT | `0x2998a90` | `0x4334ea0` | `0x546b6f0` |
| 0x1b | SHL | `0x2998b80` | `0x4334f90` | `0x546b7e0` |
| 0x1c | SHR | `0x2998cc0` | `0x43350d0` | `0x546b920` |
| 0x1d | SAR | `0x2998870` | `0x4334c80` | `0x546b4d0` |
| 0x0b | SIGNEXTEND | `0x298f430` | `0x432cf70` | `0x546a430` |

The [checker](compare.py) uses [the earlier instruction-table reader](../RE-002-node115-tokio-revm-control-raw/compare.py).
It locates the five 256-entry tables by matching all 64 distinct PUSH,
DUP and SWAP handlers, then independently verifies four source positions
per table. Each measured slot points to a complete FDE and no second
slot of the same table points to that FDE. Group A occurs at tables
`0x6441210` and `0x6441f00`. Group B occurs at `0x6485ef8` and
`0x6486c60`. Group C occurs at `0x649eea0`.

Group A uses the owned DummyHost probe with one codegen unit.
Groups B and C use independent borrowed and boxed instantiations
with 16 units each. These latter two groups have equal code but
separate compiler sections and mangled symbols. Their assignment
is interchangeable. All 18 compiler symbols are distinct. For
multi-unit tables, GNU ld combines the objects with `-r` solely to
resolve the table's symbol relationships. The checker reads each
measured function and RELA list from its original compiler object
and verifies agreement with the table. No node operand enters a build.

The compiler's SIGNEXTEND function references
`revm-interpreter-41.0.0/src/instructions/arithmetic.rs` at line 131,
column 26 and a multiplication overflow helper. Node has the same
source location in its vendored path through records `0x64437d8`,
`0x6486a20` and `0x64a9d10`. The three indirect calls use slot
`0x64df870` pointing to `0x1681dc0`. These observations carry
no credit for the slot, helper or other callers.

## Input discrimination

The [build](build.py) uses Rust 1.95.0, optimization level three
with overflow checks, the unmodified public revm-interpreter 41.0.0
and the [pinned ruint 1.20.0 archive](../RE-002-node115-ruint-div-link/ruint-1.20.0.crate).
The [manifest](probe.toml), [resolution](probe.lock) and [library](table.rs)
build only the prerequisite probe. The final rustc invocations use the
[host variants](../RE-002-node115-tokio-revm-control-raw/table.rs) from
the earlier table analysis. No node lockfile is inferred.

| ruint input | SIGNEXTEND | SLT | SGT | SHL | SHR | SAR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1.18.0, Wave 6 | 327 | 244 | 244 | 284 | 330 | 555 |
| 1.20.0, one unit | 371 | 240 | 240 | 312 | 305 | 535 |
| 1.20.0, 16 units | 368 | 237 | 237 | 309 | 302 | 532 |
| 1.21.1, zforks Wave 2 | 350 | 220 | 235 | 225 | 220 | 244 |

Both control libraries compile revm-interpreter 41.0.0. They agree
on the four source positions and miss the measured lengths in all
18 cases each. The control graphs also differ in other dependencies.
The probes do not establish a unique release, fork, host or profile.
In particular the earlier [ruint comparison](../RE-002-node115-ruint-div-link/)
provides separate version evidence. Initial resolution with
alloy-eip7928 0.4.13 failed because revm-state 41.0.0 accessed the
private `CodeChange.new_code` field at lines 141 and 159 of
`src/bal/alloy.rs`. The checked resolution uses 0.4.5.

The [offline log](offline.log) covers 5,949 single-byte mutations,
six field omissions, 90 wrong roles and 18 shifted start controls.
The checker rejects each. Applicable licenses include
[REVM](REVM-LICENSE-MIT), [ruint](RUINT-LICENSE-MIT) and
[Rust](RUST-LICENSE-MIT).

## Offline replay

Run at repository root with the public crate archives cached, Rust
1.95.0, Python supporting tar extraction filters, pyelftools 0.33,
Capstone 5.0.7 and GNU readelf and ld. Use fresh output paths. The
two existing control harness builds may be reused.

```sh
set -eu
root=research/work-items/RE-002-node115
p=$root-tokio-revm-signed-ops
(cd "$p" && sha256sum -c MANIFEST.sha256)
triple=x86_64-unknown-linux-gnu
cargo +1.95.0 build --release --locked --offline \
  --manifest-path "$root-rust-vendor-wave6-census/w6_alloy_revm_deep/Cargo.toml" \
  --target-dir work/revm-op-early
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
  --target "$triple" --manifest-path "$root-zforks-wave2-byte-matches/w2_alloy_evm/Cargo.toml" \
  --target-dir work/revm-op-late
for k in a b; do
  python3 -B "$p/build.py" --target-dir "work/revm-op-$k" \
    --early work/revm-op-early/release/deps/librevm_interpreter-*.rlib \
    --late work/revm-op-late/$triple/release/deps/librevm_interpreter-*.rlib
  python3 -B "$p/compare.py" --target-dir "work/revm-op-$k"
done
```

The comparison always checks the recorded compiler bytes, source
witnesses and controls. Use `--strict-local` to require the original
build-specific hashes too. The paired clean roots passed strict
comparison. Neither the captured node nor a probe executable ran.
