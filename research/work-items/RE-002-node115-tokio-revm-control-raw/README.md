# RE-002 #3929 · REVM instruction tables and short handlers

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Five complete instruction tables lead to twelve distinct three-byte FDEs.
All 36 bytes match rustc 1.95.0 object sections directly. The four handlers
have no compiler relocations. No operand from the node enters a probe.

## Which interpreter source agrees?

The probes compile the public `instruction_table` generic for
`EthInterpreter`. Each ELF table has 256 absolute function relocations.
[The checker](compare.py) follows each method's references to Rust source
locations through the object relocation and its addend, including the
offset into the file-name section. On node, RELATIVE entries identify the
corresponding methods. RIP-relative LEAs inside each complete FDE identify
the file, line and column independently.

| Source | EXTCODESIZE | EXTCODECOPY | KECCAK256 | MLOAD |
| --- | --- | --- | --- | --- |
| `revm-interpreter` 37.0.3 | 64:45 | 112:38 | 142:28 | 142:28 |
| 41.0.0 | 67:45 | 115:38 | 142:28 | 142:28 |
| 43.0.2 | 67:45 | 115:38 | 144:28 | 144:28 |
| Node #115, all five tables | 67:45 | 115:38 | 142:28 | 142:28 |

The first two are `z_vendor/revm-interpreter/src/instructions/host.rs`
and the other two are `z_vendor/revm-interpreter/src/interpreter_types.rs`.
The latter pair shares one location per table group. All four checks
hold for 41.0.0, and each other candidate misses two per table.
All three versions agree on the short instructions. These earlier and
later public releases are controls. The data discriminate the tested
versions without identifying an original lockfile, fork or complete crate.

## Which code belongs to each slot?

Before examining the four handlers, the verifier intersects candidate table
bases using opcode indices 0x60 through 0x9f, PUSH1–32, DUP1–16 and SWAP1–16.
All 64 complete supporting bodies agree directly with distinct compiler
sections in all five tables. The [earlier DUP work](../RE-002-node115-revm-dup-link/)
studied the same addresses. No neighboring code or table bytes are counted.

| Table bases | STOP | INVALID | unknown | JUMPDEST |
| --- | --- | --- | --- | --- |
| `0x6441210`, `0x6441f00` | `0x2999600` | `0x29996f0` | `0x2999700` | `0x2999710` |
| `0x6485ef8`, `0x6486c60` | `0x4335a00` | `0x4335af0` | `0x4335b00` | `0x4335b10` |
| `0x649eea0` | `0x4f06540` | `0x4f06550` | `0x4f06560` | `0x4f06570` |

STOP occupies opcode 0, INVALID 0xfe, JUMPDEST 0x5b. The 102 slots
for unknown opcodes, including 0x0c, share one function per group.
The checker requires exactly the same users of each function in the
compiler and the target. Every one-byte flip, every wrong role in
the group and every destination shifted by one fails. [Records](records.json)
contain the full slot sets, locations and unmasked results.

The three compiler instances use the public owned DummyHost, mutable
reference and boxed Host implementations. Each contributed section has
a distinct Rust symbol and is used once. Their assignment follows the
table order for accounting only. These tiny handlers do not read the
host, and the concrete host remains unresolved. Other methods include
layout differences. In particular, the compiled EXTCODESIZE and
EXTCODECOPY host behavior has no byte-equivalence claim here.

## Static offline replay

Two separate output roots used the same three prebuilt public Rust
libraries. Their SHA-256 values and object section names are in
[local.json](local.json). The input archives are the published REVM
interpreter versions in the existing [std-vendor](../RE-002-node115-thinlto-std-vendor-census/sv2/),
[Wave 6](../RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep/)
and [Wave 3](../RE-002-node115-thinlto-wave3-census/w3_alloy25/) Cargo locks.
Compiler fragments retain their [MIT license](REVM-LICENSE-MIT).

Set `r37`, `r41` and `r43` to the corresponding `librevm_interpreter-*.rlib`
paths in their release deps directories. Keep their dependency directories.
For clean prerequisite builds, use the locked caches and harnesses below.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-revm-control-raw
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=research/work-items/RE-002-node115
triple=x86_64-unknown-linux-gnu
for item in 37:thinlto-std-vendor-census/sv2 41:rust-vendor-wave6-census/w6_alloy_revm_deep 43:thinlto-wave3-census/w3_alloy25; do
    v=${item%%:*}
    h=$root-${item#*:}
    cargo +1.95.0 build --release --locked --offline --target "$triple" \
        --manifest-path "$h/Cargo.toml" --target-dir "work/revm-$v"
done
r37=$(echo work/revm-37/$triple/release/deps/librevm_interpreter-*.rlib)
r41=$(echo work/revm-41/$triple/release/deps/librevm_interpreter-*.rlib)
r43=$(echo work/revm-43/$triple/release/deps/librevm_interpreter-*.rlib)
for k in a b; do
    python3 -B "$p/compare.py" --rlib37 "$r37" --rlib41 "$r41" --rlib43 "$r43" \
        --target-dir "work/revm-table-$k" --build
done
```

Use Python 3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf.
Omit `--build` to reuse existing probe objects. Add `--strict-local`
for identical input and object metadata. Both original roots passed
strict comparison. A different 41.0.0 library also gave byte-identical
records and bodies, with a different metadata hash. The [offline log](offline.log)
is from static inspection. Neither the captured node nor any probe ran.
