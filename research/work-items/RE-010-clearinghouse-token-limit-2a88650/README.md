# RE-010 — Clearinghouse token limit at `0x2a88650`

**0/971 differing bytes** on Linux x86-64 node #115 after placing 31
rustc ELF RELA fields. The raw function differs in 122 bytes. The
[offline log](offline.log) includes ten behavioral tests and two
single-byte rejection controls.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The FDE at `.eh_frame+0x4c8808` covers ELF VAs
`[0x2a88650, 0x2a88a1b)`. The 40-byte LSDA at `0x25570c` matches
rustc's exception table. A failed house unwrap lands at +0x3b0 for
cleanup. A panic during cleanup lands at +0x3c5.

## Behavior and evidence

The caller at `0x2a88a20` returns zero for index zero. Otherwise it
loads the indexed house's token at +0x58, sets the mode to 1 for token
zero and 0 for other tokens, and tail-jumps at `0x2a88aa1`. The
[reconstruction](src/main.rs) models the five inputs as exchange, 20-byte
key, token, mode and index. Only the low mode bit is tested.

1. Check the index against +0x1340 and use the pointer at +0x1338 with
   stride 0x510. Each successful house lookup drops an eager error tagged
   0x156. An invalid index unwraps at
   `l1/src/dex_registry/clearinghouses.rs:11:29`.
2. The signed minimum at house +0x378 disables the cap. Otherwise convert
   the unsigned word at +0x488 to `i64` and subtract the signed word at
   +0x4a8. Conversion failure panics at `l1/src/qtys/mod.rs:847:1`.
   Subtraction overflow reports `impl_ntl.rs:70:1` and saturates.
   Clamp the result to zero from below.
3. Mode 1 checks the token against house zero. A mismatch creates and
   drops a 0x17d error containing the 14-byte string `token mismatch`
   and returns zero. A match uses house zero again, passing the key, 4
   and the byte at +0x509 to a signed helper. Clamp negative results to zero.
4. Mode 0 looks up the key at exchange +0x3f0 with an eager lazy-static
   fallback. Search by unsigned token in a deque of 32-byte rows or a
   B-tree of 24-byte values. Missing balances default to zero. Subtract
   the second unsigned word from the first. Underflow reports
   `impl_wei.rs:6:1` and yields zero. Divide by 100, rounding down.
5. Return the smaller of the branch amount and the cap when present.

| Role | Direct VA or GOT slot → VA |
| --- | --- |
| Eager error drop, mismatch drop | `0x44e0810`, `0x2aae850` |
| Account lookup, deque search | `0x4716cc0`, `0x45584b0` |
| Signed helper | `0x64e7178 → 0x447c3b0` |
| Arithmetic report | `0x64e4ea8 → 0x4524e40` |
| Allocation, failure | `0x64df480 → 0x6355830`, `0x64df498 → 0x141e264` |
| Once initialization | `0x64df9f0 → 0x5c87d50` |
| Unwrap failure, cleanup panic | `0x64df6a0 → 0x1680c30`, `0x64df4c0 → 0x1680cab` |

Names, field meanings and Rust types are inferred. The byte claim covers
`resolve` only. Callee bodies, the default account contents and original
source coordinates are outside the match. The [tests](src/tests.rs)
use local fixtures for external calls, including a simulated allocation
failure. The terminate path is checked statically.

## Offline reproduction

Use Bash, Python 3.10+, GNU utilities, a system linker and plain rustc
1.95.0 for x86_64-unknown-linux-gnu. Set `RUSTC` to override the supplied
toolchain path or PATH fallback. The [build](check.sh) uses edition 2021,
optimization level 3, overflow checks and 16 codegen units.

```sh
sha256sum -c MANIFEST.sha256
./check.sh /tmp/neon_758_hl/hl-node > /tmp/hl2_re.log
cmp offline.log /tmp/hl2_re.log
```

The [verifier](compare.py) reads the node as data and checks the complete
function symbol, RELA sites, kinds, symbols and addends. It computes each
signed displacement as `S + A - P`. The two references to the state at
`EMPTY + 80` have addend 76. All others have addend −4. Every byte is
compared. Independent copies with a flipped bit at +0x46 (call opcode)
and +0xd7 (GOT displacement) must each fail at exactly that offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc | `b664ba5b522fc67cdb01ccec719b00d50562645c965bb48fa8b0f65dc02673b5` |
| Target and placed | `e6614a78f17c3f0e518beeb5f0dca9a6a594a3d350b346d55bf1ea668f839bc2` |
