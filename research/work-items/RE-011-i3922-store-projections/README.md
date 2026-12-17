# RE-011 · #3922 · Store projection polls

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Partial evm-rpc identity evidence, slice B. The two complete .eh_frame ranges below are
link-time VAs with exclusive ends. The prior Rust harness and negative result are in
[store-block-x-partial](../RE-011-i3922-store-block-x-partial/README.md)
at 1ea8993f74. This packet adds the two poll comparisons, their registry entries and
generated coverage. The earlier packet is unchanged.

| Poll | FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| block_view | 0x2a0b330..0x2a0b969 | 1593 | 1447 | 37 | 0 |
| transaction_at | 0x2a0c920..0x2a0ced9 | 1465 | 1321 | 36 | 0 |

## Observations

The hash and number handlers call block_view at 0x2a2372a and 0x2a24ac8.
It saves the flag from +0x118 at +0x12b. The transaction handlers call
transaction_at at 0x2a26b6e, 0x2a29b57 and 0x2a29fa9. This poll saves an
eight-byte index from +0x18 at +0x28. Both await 0x2a0bf50. Inner tag 4
suspends, 3 invokes the error converter through 0x64e2230, and 2 returns absence.
On 0 or 1 each poll moves the 0x378-byte prefix and drops two vectors and the
tail before handing the prefix to the converter. The cleanup path can still
drop the prefix through 0x29ed650.

* At 0x2a0b5b1 the destination is rsp+0xcd8. The call at 0x2a0b784 passes
  that same slot through GOT 0x64e2258 (0x1720370) with the flag. Converter
  tag 2 becomes error tag 3. Other results pass through a 0x3c0-byte copy.
* The transaction converter through 0x64e2250 (0x171fb30) receives the saved
  index. Its whole 0x230-byte optional result passes through with no retagging.
  The state bytes are +0x12a and +0x139 respectively.

## Rust inference and counterexample

The match uses a destructuring let-else on the awaited temporary. In the
cross-crate converter models, consuming the prefix explicitly with drop(h)
after reading the transaction count changes the LLVM argument summary from
captures(address) to readonly captures(none). ThinLTO can then forward the
binding slot. Removing only these two drops reproduces the extra copy and
lengths 1609 and 1481. This explains the earlier 16-byte excess without
changing the poll's ownership semantics. It does not identify the original
source spelling. See [block projection](../RE-011-evm-block-projection-115/README.md)
for independent evidence of the Boolean's meaning.

## Reproduce

From the repository root, with the locked crates cached, rustc 1.95.0
(59807616e), Python 3 and pyelftools 0.33 for reading compiler objects:

```sh
p=research/work-items/RE-011-i3922-store-projections
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two builds used release opt-level 3, ThinLTO, 16 codegen units, overflow
checks and save-temps. The verifier compares unlinked compiler output with
bodies.bin and records.json including all raw differences. Only four bytes per
object PC32, PLT32 or GOTPCREL field are excluded. It checks the symbol and
destination bijection across both functions, direct callers, GOT bindings,
and rejects unmasked and corrupted comparisons. The rebuild reads all eight
PC32 table entries from the objects, subtracting each field's table offset
from the addend. It compares destinations relative to each poll with tables
0x601284 and 0x6012dc. The source path and brace positions intentionally
reproduce the async panic Locations at 0x6444f38 and 0x6445058. The verifier
resolves both object file references and target RELATIVE pointers and checks
path bytes, length, line and column. No executable was built from target bytes.

## Limits

Only these two poll bodies qualify. Both have relocation differences. The
converters, database fetch, full type definitions, allocator and other
out-of-line helpers remain models or external edges. Their bodies, linked
layout, exception tables and full handler behavior remain unverified. Only
the Rust harness ran. The component identity gate stays open. Next investigate
the error payload merge in the shared 0x2a0bf50 poll.
