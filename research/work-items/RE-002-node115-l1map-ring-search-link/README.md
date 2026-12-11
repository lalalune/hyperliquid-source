# RE-002 · Linked Rust alloc ring search

The 20-byte key search reached from the Foundation L1Map entry at 0x4dc2d80 matches all 459 bytes of the node #115 function at 0x57f3e50. Its unlinked Rust object matched 444 bytes. Together with the three earlier scalar matches, the four search destinations in [the caller analysis](../RE-002-node115-l1map-ring-search/README.md) now match 1,326 of 1,326 instruction bytes. The five parent entry functions still have open comparisons.

The reference ELF is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The rebuild follows the two direct call edges from the independent caller analysis to obtain the function address, then reads the ELF's named memcmp GLOB_DAT relocation to place the GOT. GNU ld 2.47 links the original five GOTPCREL relocations from the Rust 1.95.0 alloc method in a fresh shared object. Its dynamic relocation names memcmp and its independently generated .text matches the target FDE with zero masks. Moving the GOT by eight bytes makes all five fields differ. The method body comes from the Rust standard library under its [upstream license](https://github.com/rust-lang/rust/blob/59807616e/LICENSE-MIT).

Run twice from the repository root with rustc 1.95.0, GNU ld, llvm-readobj and Python. The comparison script operates on static inputs.

```sh
p=research/work-items/RE-002-node115-l1map-ring-search-link
python3 -B "$p/rebuild.py" work/ring-link-a
python3 -B "$p/rebuild.py" work/ring-link-b
cmp "$p/linked.bin" work/ring-link-a/linked.bin
cmp "$p/comparison.json" work/ring-link-a/comparison.json
diff -qr work/ring-link-a work/ring-link-b
```
