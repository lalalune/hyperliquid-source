# RE-002 · UTF-8 iteration and want polling in node #115

Two adjacent functions match the unmodified Rust sources selected by the [reth-workspace-v2.4.1 lock](../RE-002-node115-vendor-census/reth-workspace-v2.4.1/Cargo.lock). The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [source-linked code](linked-code.bin) contains 578 bytes in two complete FDEs. Including the 14-byte LLD alignment before [zmij](../RE-002-node115-zmij-source-link/README.md) gives all 592 bytes in [0x5d0de50, 0x5d0e0a0), SHA-256 `b1f15a9fc6a75fbbb8bb4f52bd4dc452b3d7cc8ffbe66c953549eb283b132d5a`.

| Public source | VA | Equal before placement | Raw match | Switch cells |
|---|---|---:|---:|---:|
| utf8_iter 1.0.4, Utf8Chars::next_fallback | 0x5d0de50 | 300 | 304 | 21 |
| want 0.3.1, Giver::poll_want | 0x5d0df80 | 254 | 274 | 4 |

The want row retains its [vendor census](../RE-002-node115-vendor-census/README.md) ID and source and target hashes. The immediately preceding FDE supplies the UTF-8 candidate extent. The four-function zmij packet begins at the next aligned address. This packet does not change that interval.

## Independent placements

1. Both compiler jump tables have one location each in .rodata. The replay links every signed cell from the object relocation to its own source function, then checks the table as a whole. The UTF-8 table starts at 0x9508d0 and the want table at 0x950ac0. The same-size error-reporting UTF-8 fallback differs at 16 positions when assigned the same table. Shifting each real function's table destination by one byte fails the corresponding raw comparison.
2. The want panic format fragment has one placement. The filename from the compiler's 24-byte source-location record and the matching RELATIVE pointer select the file, line and column tuple at 0x64c7f28. The byte following that record is the start of the zmij location run. The named _Unwind_Resume import's ordinal supplies its PLT entry. The [independent LLD probe](../RE-002-node115-crt-plt-source-link/README.md) previously reproduced the complete PLT from the same import order.
3. The Rust 1.95.0 libcore object ties the unsigned pointer-sized Display method to the same input section as the u64 method in the [standard library census](../RE-002-node115-std-census/README.md). Both 0x64df6c8 and 0x64e0a98 resolve to 0x1689420. The independent liballoc swap_remove assertion body matches one full 68-byte FDE when linked to the former slot, its own format string, its own location and the panic_fmt GOT slot. The latter choice changes two bytes of poll_want. The [records](linked-comparison.json) keep both alternatives, every field and the control hashes. No target instruction displacement enters the candidate build.

The UTF-8 and want bodies are compared without masks. The helper check receives no additional credit. The original registry also identified want 0.3.2 as a compatible object candidate. These matches leave the original dependency graph, unique package versions and runtime behavior open.

## Offline replay

Use Rust 1.95.0 with x86-64 Linux standard libraries and bundled LLD, GNU as and ar 2.47, Python 3.14.8 and pyelftools 0.33. The three packages are [utf8_iter 1.0.4](https://static.crates.io/crates/utf8_iter/utf8_iter-1.0.4.crate), [want 0.3.1](https://static.crates.io/crates/want/want-0.3.1.crate) and [try-lock 0.2.5](https://static.crates.io/crates/try-lock/try-lock-0.2.5.crate). The verifier checks their hashes against the existing lock and preserves the original [UTF-8](UTF8-ITER-LICENSE), [want](WANT-LICENSE) and [try-lock](TRY-LOCK-LICENSE) MIT terms.

Run from the repository root with the three .crate files in one cache directory. The replay compiles the libraries with optimization level 3 and overflow checks enabled. It remaps the source directories to their z_vendor paths and links the two complete functions independently. It never executes the node or the reconstructed code.

```sh
p=research/work-items/RE-002-node115-utf8-want-link
cache=$(mktemp -d)
for pair in utf8_iter/utf8_iter-1.0.4 want/want-0.3.1 try-lock/try-lock-0.2.5
do
  curl -fsSL "https://static.crates.io/crates/$pair.crate" -o "$cache/${pair##*/}.crate"
done
python3 -B "$p/rebuild.py" --cache "$cache"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two independent cached replays produced identical outputs.

```text
2b6d5e2677352995582920f4bb9d4ebc4835394836cf7fb30c69fb96f05808a9 linked-code.bin
e7d7659c3d047420be60e2df4e6ec134a52d416a20feeb45aee82a03648437ce linked-comparison.json
```
