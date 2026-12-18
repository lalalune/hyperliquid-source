# RE-002 #3929 · REVM jump table formatter

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## One candidate

The complete FDE `0x5bde720..0x5bde812` agrees with 210 of 242 bytes
from rustc's unlinked section for `<revm_bytecode::JumpTable as Debug>::fmt`.
The [compiler body](body.bin) has ten unfilled four-byte RELA fields.
All 202 bytes outside those fields agree. The independently linked
executable agrees in 209 bytes. There is no exact match or placement.
The [records](records.json) retain the full raw differences and
[local metadata](local.json) records the compiler object, executable
and their separate comparisons. Only one compiler section is proposed,
from the two-unit build. The four-unit build is a repeat control.

Both the local executable and the target reference `JumpTable` followed
by `map` at displacements +0x17 and +0x48 of the formatter. The field
at +0x4f refers to a 24-byte, 8-aligned argument vtable. The local
symbols identify a String drop and Debug formatter. The node's table
at `0x64bf090` has 21-byte and 20-byte destinations at `0x5bde580`
and `0x5bde010`. Those short functions have no new ownership claim.
In particular, an earlier JSON cleanup label at `0x5bde580` describes
a shared code shape. This evidence concerns the formatter's use.

The +0x41 field calls `0x5bde940`. Its +0x90 field in turn calls
`0x5bdeac0`. The local build follows the same two symbol relationships
at different addresses. The [checker](compare.py) validates lowercase
hexadecimal digits in both functions, the SSSE3 low-nibble mask, the
formatter's closing delimiters and shared slots for deallocation,
unwinding, and CPU-feature detection. Addresses from the target are
used for observations only. No operand was substituted.

| Existing helper | Compiler bytes equal | Linked bytes equal | Outside fields |
| --- | ---: | ---: | ---: |
| `0x5bde940` encode_inner | 339/372 | 336/372 | 328/328 |
| `0x5bdeac0` encode_ssse3 | 303/319 | 306/319 | 303/303 |

These helper observations carry no new credit or changes to earlier
const-hex evidence. An earlier label mentions 1.14.0. Agreement with
1.14.1 here does not distinguish those releases. Omitting any one
of the 25 fields across the three bodies fails. Each of 833 individual
literal flips also fails.

## Public inputs and controls

The [probe](probe.rs) references `JumpTable` formatting, construction
and Bytecode operations. Both variants compile the same public
revm-primitives and revm-bytecode 41.0.0 sources, checked against
the SHA-256 values in the [Wave 6 lock](../RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep/Cargo.lock).
The compiler fragment retains its [MIT license](REVM-LICENSE-MIT).

| Existing rlib input set | Debug bytes with 1, 2, 4 codegen units | Two-unit encode_inner |
| --- | --- | ---: |
| [Wave 3](../RE-002-node115-thinlto-wave3-census/w3_alloy25/), Alloy primitives 1.7.3 and const-hex 1.14.1 | 567, 242, 242 | 372 |
| [Wave 2b](../RE-002-node115-thinlto-wave2-census/w2b/), Alloy primitives 1.5.2 and const-hex 1.20.0 | 357, 353, 353 | 156 |

These two input sets differ in several dependencies. The results
narrow plausible builds without identifying the original dependency
graph. The adjacent 273-byte extent at `0x5bde820` remains unmatched.
The Arc destruction candidates measure 256 or 261 bytes.

## Offline replay

Use Python with tar extraction filters, pyelftools 0.33, GNU readelf,
nm, cc and Rust 1.95.0. Use a separate empty target directory per
prerequisite harness so each input glob selects one rlib. Both runs
can reuse the same prerequisite archives and directories.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-revm-jump-table
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=research/work-items/RE-002-node115
triple=x86_64-unknown-linux-gnu
for item in w2:thinlto-wave2-census/w2b w3:thinlto-wave3-census/w3_alloy25; do
    tag=${item%%:*}
    h=$root-${item#*:}
    t=work/jump-$tag
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline \
        --target "$triple" --manifest-path "$h/Cargo.toml" --target-dir "$t"
    d=$t/$triple/release/deps
    for k in a b; do
        python3 -B "$p/build.py" --target-dir "work/jump-$tag-$k" \
            --cache "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/index.crates.io-* \
            --alloy-primitives "$d"/liballoy_primitives-*.rlib \
            --serde "$d"/libserde-*.rlib --once-cell "$d"/libonce_cell-*.rlib \
            --bitvec "$d"/libbitvec-*.rlib --tikv-jemallocator "$d"/libtikv_jemallocator-*.rlib
    done
done
for k in a b; do
    python3 -B "$p/compare.py" --target-dir "work/jump-w3-$k" --control-dir "work/jump-w2-$k"
done
```

The [build](build.py) verifies public crate archive hashes and uses a
[link driver](capture.py) to retain compiler objects before forwarding
the original arguments to cc. Neither executable nor the node runs.
Add `--strict-local` to require identical build metadata and linked
hashes. Both original roots reproduced the [offline log](offline.log)
and passed strict comparison.
