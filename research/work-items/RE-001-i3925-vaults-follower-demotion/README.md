# RE-001 #3925 · Follower tree demotion

Linux x86-64 hl-node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. Static analysis. Source baseline d0a4de5db0.

## Which rows can the deposit update collect?

The [deposit reconstruction](../RE-001-i3925-vaults-deposit-shares-narrow/README.md)
models two 12-byte fields as unrestricted words. The entry path provides
a further constraint on the 48-byte follower value.

* In the 2,367-byte share update at 0x44ad9e0, the call at 0x44ae056
  reaches 0x3cd3550. This entry routine checks the tree tag and length
  below 32 at 0x3cd3570..0x3cd358f. It clears the root and length and
  calls 0x3dd3680 at 0x3cd3614. The resulting compact storage has head
  zero at 0x3cd36aa.
* The 769-byte collector reads the count at iterator offset 64. At
  0x3dd37a6 it calls dying_next. It copies the key from node+0x218
  with stride 20 and reads a value with stride 48. At 0x3dd3809
  it loads the word at value+36. The zero branch at 0x3dd380f ends
  collection. A nonzero word is stored at output row+60 before the
  output advances by 72 at 0x3dd3850.
* [src/main.rs](src/main.rs) uses a NonZeroU32 at that offset so Rust
  can represent an absent row with a zero word. This is a sufficient
  layout. Neither a source type nor the meaning of that word follows
  uniquely. The plain-u32 build has the same row size but generates
  a 753-byte function. No malformed Rust values are constructed.

## Comparison

The previously unregistered FDE 0x3dd3680..0x3dd3981 matches the
Rust 1.95.0 alloc Vec SpecFromIter specialization. Two fresh ThinLTO
builds agree. Of 769 bytes, 714 agree raw and all 713 outside fourteen
four-byte compiler RELA fields agree. [records.json](records.json) retains
the offsets and symbols. [bodies.bin](bodies.bin) contains the original
object section. The only masked hit in .text is the caller-selected FDE.
All 769 individual byte perturbations fail the comparison or binding check.

Five PLT32 calls reach dying_next at 0x3913600 and one reaches reserve
at 0x43bd910. The verifier checks the complete FDE extents of both.
Two others reach the named _Unwind_Resume PLT entry. Six GOTPCREL
operands reach four aligned slots with checked RELATIVE addends.
[offline.log](offline.log) lists destinations in operand order.
The callee bodies, unwind metadata, linked placement, full deposit
caller and complete component denominator remain outside this match.
Only rust-alloc dependency credit is requested. No gate change.

## Offline replay

From the repository root with Python 3, Capstone, pyelftools and Rust 1.95.0

```sh
p=research/work-items/RE-001-i3925-vaults-follower-demotion
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B tools/vaults_registry_i3925.py --overlaps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The next question is whether the same layout explains the follower
collector at 0x3dda220 on the earlier snapshot path.
