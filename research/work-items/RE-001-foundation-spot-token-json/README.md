# RE-001 #3906 · JSON token_id_to_token

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9a8b13e0d1. Does the 24-byte row encode a fixed-width hex key
and which integer does the value reader expect?

## ELF observations

In the FDE starting at 0x1e54850 the duplicate branch at 0x1e54cd4
reaches 0x1e57460 and the 17 bytes `token_id_to_token` at 0x5d24f6.
The fallthrough scans whitespace and branches at 0x1e54d07 to the
colon check at 0x1e551d5. The call at 0x1e551f7 reaches 0x2d89070.
Its call at 0x2d892b9 reaches the complete visitor FDE
[0x27abfe0, 0x27ac26f).

The calls at 0x27ac059 and 0x27ac081 check for another key (0x1db9350)
and read it (0x2925850). The key reader sets length 16 at 0x29258e4
and calls 0x26fa2a0 at 0x29258f8. The visitor stores the key in the
first 16 bytes and the value at +16. Growth uses 0x64e6768 to
0x43bbf00. The value call at 0x27ac11a reaches 0x1d77620.
At 0x1d77729 its Expected vtable is 0x6435570. The RELATIVE slot
at +24 resolves to 0x26a1c00, whose formatter uses the five bytes
`usize` at 0x94518f. The builder is 0x2da5930 and rejection uses
`duplicate key` at 0x5f7454.

## Reconstruction and controls

[rows.rs](rows.rs) uses H128 and usize newtypes. Their names and
the exact source types remain inferred. Sharing JSON MapAccess with
two other key types separates has_next_key from the key reader.
The single-map six-unit trial produced 593 bytes. Two clean six-unit
builds here agree across six map and 15 serde_core objects. The u64
control yields identical visitor bytes. [census.py](census.py) follows
the object reader through its Expected vtable to the formatter and
literal in both builds. Only usize reproduces the target diagnostic.

[bodies.bin](bodies.bin) keeps the unmodified object body. 602/655
bytes match raw and 599/599 outside 14 four-byte PC32, PLT32 and
GOTPCREL displacements with addend -4. [census.json](census.json)
records each raw difference, destination and helper comparison.
The FDE instructions agree allowing trailing alignment NOPs and all
40 LSDA bytes agree. Only this FDE matches the unmasked bytes.
Changing the value reader, growth slot or builder survives masking
and fails binding. The checker also rejects a one-byte shift, lengths
654 and 656 and all 5,240 single-bit changes.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, binutils, rustc 1.95.0.
From the root with cached locked dependencies and fresh output paths.
Static analysis and compilation only. No captured or probe execution.

```sh
set -eu
d=research/work-items/RE-001-foundation-spot-token-json
p=research/work-items/RE-001-node115-vote-tracker-map-28023d0
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=5 RUSTFLAGS='-C save-temps -C symbol-mangling-version=v0' \
  taskset -c 0-4 cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path "$p/Cargo.toml" --target-dir work/deps74
for i in a b wide; do taskset -c 0-4 bash "$d/build.sh" work/spotfinal74$i work/deps74 6 "$i"; done
python3 -B "$d/census.py" work/spotfinal74a work/spotfinal74b work/spotfinal74wide >work/spotreplay74.log
cmp "$d/offline.log" work/spotreplay74.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27abfe0 --stop-address=0x27ac26f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1e54850 --stop-address=0x1e58f97 artifacts/node/115/hl-node
```

Append --write to the Python invocation to regenerate the census and
body. Initial registration uses `python3 -B "$d/register.py"` followed
by `make catalogue`.

## Gaps

No raw-identical body or helper credit. The key check, key reader
and value reader qualify outside fields with 343/355, 193/209 and
342/389 raw bytes respectively. [offline.log](offline.log) retains
the builder (438 vs 432), peek_error (207 vs 102) and read.rs
Location mismatch (line 597 vs 570 and different paths). Recursive
edges, allocator, complete data, vtable, CIE and linked identity
remain open. No gate change.
