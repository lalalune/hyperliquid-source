# RE-001 · Quorum policy caller and selected sum

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the [integrated comparison](../RE-001-node115-foundation-quorum-fold/README.md). Independent Rust under MIT, Rust 1.95.0 standard library under MIT OR Apache-2.0.

## Evidence

The parent FDE at `0x36874e0` calls `0x3bcad50` at `0x36875bc`. The latter prepares the two iterators and passes the location `base/src/quorum_policy.rs:72:9` to the checked comparison at `0x422e280`. Its first fold at `0x43516d0` advances selected keys, performs a tree or deque lookup, skips a missing value and branches out on carry at `0x435171c`. See the [policy tests](../../../src/node115-base/tests/quorum_policy.rs) for both representations and overflow boundaries.

| Complete FDE | Build | Raw agreement | Outside relocation fields |
|---|---|---:|---:|
| `0x3bcad50..0x3bcae80` | [caller](caller.rs) with the production map and row iterator | 297/304 | 296/296 |
| `0x43516d0..0x4351882` | [production modules](modules.rs) compiled together | 419/434 | 418/418 |

The [records](records.json) and [rebuilt bytes](rebuilt.hex) retain both full comparisons. All six masks are four-byte ELF relocation fields with addend −4. The caller has a PC32 location and PLT32 comparison call. The fold has two PLT32 key advances to `0x37c5980`, one GOTPCREL memcmp call through `0x64dfb50` and one PLT32 search at `0x4553fd0`. The verifier checks every destination, resolves the dynamic import, and checks the already credited 459-byte [deque body](../RE-001-node115-foundation-map-search/README.md) again. The original path and the reconstruction's own call site are resolved independently and differ.

These are two local ThinLTO builds. Explicitly constructing the two row iterator variants and mapping to copied weights in the caller preserves its observed ABI. Using the cross-crate iter method directly produced 321 bytes at four codegen units. The standalone caller's comparison is 685 bytes versus 387. The production module build emits a 502-byte key iterator versus 534. The [release library comparison](../RE-001-node115-foundation-quorum-fold/README.md) and [sysroot evidence](../RE-002-node115-wave20-sysroot-mono-census/README.md) are separate witnesses. No combined linked image, data identity, parent ownership, or validator semantics are inferred.

## Offline replay

First run the two locked release builds in the integrated comparison packet, then from the repository root under Bash run

```sh
w=work/foundation-wave20-integrated
z=research/work-items/RE-001-node115-foundation-quorum-caller
flags=(--edition=2024 --crate-type=lib -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie --emit=obj)
for i in a b; do
    mkdir -p "$w"/{modules,caller}-$i
    rustc +1.95.0 --crate-name node115_base "${flags[@]}" -C codegen-units=16 --out-dir "$w/modules-$i" "$z/modules.rs"
    rustc +1.95.0 --crate-name roots "${flags[@]}" -C codegen-units=4 --out-dir "$w/caller-$i" \
        -L "dependency=$w/weights-$i/release/deps" --extern "node115_base=$w/weights-$i/release/libnode115_base.rlib" "$z/caller.rs"
    python3 "$z/verify.py" "$w"/{caller,modules}-$i
done
```

[Offline results](validation.txt) include controls mutating both entry opcodes, the carry branch and each relocated operand after authentication. No captured executable was run.
