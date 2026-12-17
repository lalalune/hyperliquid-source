# RE-006 #3915 · Partial fills after aggregate saturation

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `5b33415148ca7ace8966a8210e4de875dcdbfe0b`.
Review #11149 `7adac285933c50483f273e3400e0e67514ae64f7` read via
`git show` only. Its slab change agrees with the arithmetic below.
Main already used replacement in priority_level.rs but subtracted the
fill directly in slab.rs. Both now use the same Level operation.

## Static evidence

[Selected instructions](target.txt) use ELF virtual addresses. FDE rows
supply context only. At 0x23ecda9 the caller saves a pointer to +0x118.
At 0x23ecf13 it checks the head, saves the level pointer and looks up
a nonvacant slot with stride 0x110. At 0x23ed1dc it reads slot +0xe0,
subtracts the stack quantity at 0x23ed1ec, calls through 0x64e4ea8 and
zeros EDX on borrow, then calls 0x25da3e0 at 0x23ed233 with R8 and R9
reloaded from the saved pointers.

The equality jump at 0x25da3fb skips the store and both updates.
R13 holds the old size and R14 the new size. At 0x25da4ae and
0x25da4ed the code subtracts R13 independently from [R8] and
[R9+0x70] for a present level. Each borrow calls through 0x64e4ea8
and leaves the new size as the total. Otherwise each adds R14 with
carry handling. The 0x25da200 variant uses the same arithmetic.
Field names and the mapping of the indirect reports to UnsignedSub
are inferred from these operations and the [slab layout](../../RE-006-book-slab-link-115/README.md).

## Regression

The integration test inserts 18,447 capped asks, cancels all except
the first, adds seven lots at its price, then fills one lot. This
produces a short book total through ordinary Rust book operations.
On the base the first case returned 744073709551621 instead of
999999999999999. The second case puts the cancelled asks at another
price so the surviving level keeps the seven extra lots.

| Cancelled price | Book after | Level after | Subtraction reports |
| --- | ---: | ---: | ---: |
| 100 | 999999999999999 | 999999999999999 | 2 |
| 101 | 999999999999999 | 1000000000000006 | 1 |

## Reproduce from the repository root

GNU objdump 2.42. Use the #115 index from `make index fde-index`.
No captured code or PR scripts ran. No byte masks.

```bash
p=research/work-items/RE-006-node115-priority-level-and-books/partial-fill
target=artifacts/node/115/hl-node
dump() {
    objdump -d -w -Mintel --start-address="$1" --stop-address="$2" "$target"
}
{
    sha256sum "$target"
    grep -E '^0x(23ebea0|25da200|25da3e0)\b' work/index/node-115-fde.tsv
    dump 0x23ecda9 0x23ecdb8
    dump 0x23ecf13 0x23ecf54
    dump 0x23ed1d7 0x23ed238
    dump 0x25da3f1 0x25da41b
    dump 0x25da4ab 0x25da577
    dump 0x25da2cb 0x25da366
} > "$p/target.txt"
```

The pinned Rust 1.95.0 toolchain was absent and rustup lacked write
access to its temporary directory. Used installed stable rustc 1.97.1
(8bab26f4f) and cargo 1.97.1 (c980f4866) with the unchanged lockfile.
Run the first test on the base with only the integration test patch
applied ([before](before.txt), exit 101), then with both source changes
([after](after.txt), exit 0). Run the final two commands on the fix
([release](release.txt), 1 passed, [suite](suite.txt), 28 passed).
Logs include exit status. Timings and thread IDs vary.

```bash
export CARGO_TARGET_DIR="$PWD/work/re006-fill"
testcmd=(cargo +stable test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml)
focus=(--test integration partial_fill_after_saturation_replaces_the_old_size -- --exact)
"${testcmd[@]}" -q "${focus[@]}"
"${testcmd[@]}" -q --release "${focus[@]}"
"${testcmd[@]}" -q
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

This tests aggregate updates with synthetic orders. Target admission of
the full sequence, journal emission, allocation, indirect helper bodies
and compiled identity remain unverified. No progress gate requested.
Next check the price sign guard in both main and the review. The Rust
priority modifier rejects before mutation, while the branch at 0x25da364
follows the aggregate writes and is reached on the null-level path.
