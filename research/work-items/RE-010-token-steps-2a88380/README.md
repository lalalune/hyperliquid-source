# RE-010 — Token operations at `0x2a88380`

**0/705 differing bytes** on Linux x86-64 node #115 after placing nine
rustc ELF RELA fields. There are 28 differences in the raw object.
The [offline log](offline.log) records ten passing Rust tests and two
rejected one-byte corruptions.

Base commit `e5d6c793cd36ba91f94d3c942ad0cadb4c3170ef`.
The FDE at `.eh_frame+0xd4394` covers the complete ELF VA range
`[0x2a88380, 0x2a88641)`. Its CIE uses `zR`, with no LSDA. The
generated frame instructions match and the function has no landing pads.

## Behavior and evidence

1. Forward the exchange, 20-byte address, token and two other words to
   the first operation with an absent optional argument and a final zero.
   The caller ignores the success payload. For each error it moves 112
   bytes into a separate aligned slot and drops the value before continuing.
   Both operations store a word at result +8 on success and set the tag
   to `0x1a2`. The [source](src/main.rs) represents this word as `u64`.
2. Check the token map at exchange +0x6c8 after the first operation.
   Search the sorted deque with stride 0xb8 or search the B-tree by
   unsigned key. Return on a miss or a null root. The outlined Rust
   search models the private B-tree interface with a root, height and
   key reference. The 32-byte return slot is at `rsp+0x90`. Tag zero
   means found. A node has its first key at +0x798, count at +0x7f2
   and edges at +0x7f8. The linked comparison uses +0x7a0 with its
   index initially set to −1.
3. On a hit, run side 2 with a copy of the address, then call the
   predicate on exchange +0x670 with the original address, token and
   mode 1. Run side 1 only when the predicate succeeds. Both sides
   receive an absent option and trailing values 2 and 3.
   The two-iteration loop keeps the substate in `r12` across side 2.
   The frame reserves 0x118 bytes. The result and lookup key share
   +0x20, the error, tree result and predicate copy share +0x90, and
   the side 2 copy uses +0x100.

| RELA field offsets | Kind | Role | Destination or GOT slot → destination |
| --- | --- | --- | --- |
| +0x03d | PLT32 | First operation | `0x2a83ef0` |
| +0x0b1, +0x1d6, +0x2ae | PLT32 | Error drop | `0x2aae850` |
| +0x0ea | PLT32 | Tree search | `0x35bf460` |
| +0x10a | PLT32 | Deque search | `0x4556410` |
| +0x162, +0x23a | PLT32 | Side operation | `0x2a8bc40` |
| +0x206 | GOTPCREL | Substate predicate | `0x64e7180 → 0x369b360` |

The byte claim covers only `target_fn`. Names, type projections and
field meanings are inferred. The search uses an explicit node model
to reproduce the call boundary. The other operation bodies and error
destructor are stand-ins. The [tests](src/tests.rs) use local
[fixtures](tests/fixtures.rs), including wrapped deque storage, two
tree levels, map replacement and address mutation.

## Offline reproduction

Use Bash, Python 3.10+, GNU utilities, a system linker and rustc 1.95.0
for x86_64-unknown-linux-gnu. Set `RUSTC` to override the pinned compiler
or PATH fallback. The [build script](check.sh) uses edition 2021 and
`-Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

The [replay script](replay.py) checks the manifest, runs `check.sh` in
a fresh build directory and compares the entire transcript to
`offline.log`. To regenerate both files after a successful check, run
`python3 replay.py record /path/to/hl-node`.

The [verifier](compare.py) reads the node as data. It validates the
symbol extent, frame data, GOT destination, call opcodes and every
RELA site, kind, symbol and addend. It computes signed displacements
as `S + A - P` with addend −4. No bytes are skipped. Two separate
copies of the placed candidate have one bit flipped at +0xe9 (tree
call opcode) and +0x206 (GOT displacement). Each must fail comparison
at exactly the altered offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc | `6654c28858f684f813e92a382738258f5f9c702063db0b062b4216e0db6125e2` |
| Target and placed | `bcefc58ea1c13bb1206e48b94960d6e238bfd00ed0becf3c983fd902f1e705db` |
