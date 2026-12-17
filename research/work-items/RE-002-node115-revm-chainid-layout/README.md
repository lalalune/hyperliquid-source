# RE-002 · CHAINID in five node #115 instruction tables

For Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, the unmodified revm-interpreter 41.0.0 CHAINID generic with the [comparison context](probe.rs) compiles to all 76 bytes of each of three complete FDEs. The compiler emits no relocations in the function. The three ranges account for 228 physical bytes and one distinct compiler body.

| FDE start | Instruction table bases with slot 0x46 pointing to this FDE |
|---|---|
| 0x2b95830 | 0x6441210, 0x6441f00 |
| 0x432d9a0 | 0x6485ef8, 0x6486c60 |
| 0x5ae56e0 | 0x649eea0 |

The earlier [RE-011 analysis](../RE-011-context-memory-log-115/README.md) observes the first two tables and a 64-bit load at host offset 0x258. The first instruction compares the interpreter spec byte at 0x1a9 with 6. The second guard checks for a full 1024-word stack. The success path pushes a zero-extended 64-bit value. The spec and stack failure paths return 0x2b and 0x2d. All five relative table references select opcode 0x46, and six other handlers match in full in each table. Two other comparisons in [records.json](records.json) remain negative. Difficulty has two relocations and timestamp has a 53-byte compiler body against 63 target bytes. No other opcode is registered here.

The earlier [same-extent comparison](../RE-002-i3929-harness-same-extent-census/) and the stock Context control both produce 75/76 bytes. Byte 24 changes from 0x78 to 0x58 in the host-field displacement. The probe implements LocalContextTr with a lazily allocated memory buffer and a boxed string for an optional error. This 24-byte local state lets rustc place configuration directly after BlockEnv and TxEnv. The stock 32-byte local state precedes configuration. The upstream instruction, stack and configuration implementations are unchanged. No padding, target constants or displacements are passed to the compiler. The probe is a layout witness. The private host type, database, memory management and original build graph remain unknown.

## Reproduction

Use rustc 1.95.0, Cargo with a populated offline cache and Python 3 with pyelftools 0.33. The [Wave 18 harness](../RE-002-node115-revm-alloy-wave18-census/harness/) pins revm and revm-interpreter 41.0.0. Published code retains its MIT license. The probe and verifier are independently authored under MIT.

```bash
set -eu
p=research/work-items/RE-002-node115-revm-chainid-layout
h=research/work-items/RE-002-node115-revm-alloy-wave18-census/harness
b=$(mktemp -d "$PWD/work/chainid.XXXXXXXX")
cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu \
  --manifest-path "$h/Cargo.toml" --lib -p hl_node115_revm_w18_lib --target-dir "$b"
python3 -B "$p/rebuild.py" "$b"
d=$b/x86_64-unknown-linux-gnu/release/deps
native=()
for path in "$d"/../build/*/out; do native+=("-Lnative=$path"); done
rustc +1.95.0 --edition=2021 --test --target x86_64-unknown-linux-gnu \
  -C opt-level=3 -C overflow-checks=yes -C lto=thin -Ldependency="$d" \
  -Ldependency="$b/release/deps" "${native[@]}" --extern revm="$(echo "$d"/librevm-*.rlib)" \
  "$p/probe.rs" -o "$b/test-probe"
"$b/test-probe"
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

The verifier selects the compiler symbols through ordinary function pointers before it reads the captured ELF. It checks their symbol sizes, relocation counts, FDE boundaries and all five table entries. [Offline results](offline.log) include two clean builds, the memory and error state test, one-bit changes in every byte, the eight other opcode choices at each site and a stock-layout control.
