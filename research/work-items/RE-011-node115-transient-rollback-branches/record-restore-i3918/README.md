# RE-011 #3918 · evm · tag 10 physical restoration and empty table data

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3f5e3bb2cd2f676c375c934c61ce19aaf9d3631d had physical helpers and
a separate ordered-map model. The physical crate now applies a complete
88-byte tag 10 record through both address paths and the slot helpers.

## Reproduce

Run from the repository root with work/ present, cached locked dependencies,
Python 3.12.3, Capstone 5.0.7, binutils 2.42 and Rust/Cargo 1.95.0.

```sh
d=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
for f in "$d"/*/replay.py; do python3 "$f" || exit 1; done
cargo test --manifest-path "$m" --release --locked --offline
cargo fmt --manifest-path "$m" --check
cargo clippy --manifest-path "$m" --offline --locked --all-targets -- -D warnings
```

## Evidence

offline.log includes the parent verifier's dispatch, branch and corruption
checks, original ELF disassembly within FDE [0x5be3400,0x5be3b49), two fresh
object builds and the differential run. All addresses are ELF VAs. Subtract
0x1000 for code, 0x2000 for the template and zero for the controls.
At 0x5be372b the loads cover address +1..21, key +24..56 and old +56..88.
Null RDX skips mutation. The two old halves are ORed and compared to zero.
The Rust boolean reports local tag recognition only. The owner discards
the helper results. The following call roles follow from the prior complete
helper comparisons and the actual new object relocations.

| Owner call | Target | Local field | Role |
|---|---|---|---|
| 0x5be37c8 | 0x5be1e70 | +0x83 GOTPCREL | select or reserve |
| 0x5be3a0c | 0x5be3340 | +0x196 PLT32 | erase |
| 0x5be3a2c | 0x5be1fd0 | +0x1e6 GOTPCREL | restore |

## Implementation and comparison

Vacancy loads 0x64bf8d8 and 0x64bf8c8 into stack +20 and +4 respectively.
The 36-byte copy at 0x5be38e8..0x5be3904 starts four bytes earlier,
at bucket end minus 44. Excluding padding leaves the table at end minus
40, also the occupied pointer adjustment at 0x5be3a18. The template's
sole RELATIVE fixup points at 0x450150. All 16 bytes there equal the
compiled PC32-referenced constant at local field +0x16a. Mask, growth
and length are 24 zero bytes, realized by direct Rust object stores
at +0x172 and +0x17e. The final eight seed bytes are separate.
A shifted pointer, bit flips at all 40 data positions and shortened or
extended spans fail. No code masks or function registration requested.

tests.log covers all 255 other tags, null context, byte order, padding,
erase and missing address. differential.rs compares the touched inner
table after each of 4096 transitions with the separately compiled parent
model, including all 256 individual old bits and final retained empties.
Only independently built Rust runs. No captured execution.

## Results and limitations

Both 656-byte Rust wrapper builds agree. The wrapper is a branch of a
larger owner in #115. It calls a seed generator where #115 inlines TLS
mixing and retains a defensive growth path after reservation. No owner
byte identity, allocation equivalence, other journal tags or gate claimed.
Next trace the slow seed path at 0x5be3b14 and compare the initializer
that resumes at 0x5be3857.
