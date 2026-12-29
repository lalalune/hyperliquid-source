# RE-010 — Bole reserve field dispatch at `0x2b98b30`

**0/750 differing bytes** on Linux x86-64 node #115 after placing two
ELF RELA fields in the function. The raw rustc function differs in eight
bytes. Both adjacent `.rodata` jump tables match **0/88 differing bytes**
(22 length slots at `0x607864`) and **0/180 differing bytes** (45 byte
slots at `0x6078bc`) after placing all 67 entries. The
[offline log](offline.log) records 22 passing Rust tests and two rejected
one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and both of its
dispatch tables. Rust names and types are inferred. The opaque
alternative models an indirect return. This function only writes the two
bytes of `Parsed`. The full result size and other variants in the
original program are unknown.

## Behavior and evidence

RDI points to the result slot. RSI and RDX supply the input pointer and
byte length. The function copies RDI to RAX, decrements the length and
checks the unsigned result against 21. Lengths outside 1–22 go directly
to the default at `+0x2a6`. Within that range, a signed 32-bit entry in
the length table at `0x607864` selects the handler. Length 1 (`+0x020`)
loads byte 0 into ECX, subtracts `0x4d` (`'M'`), checks unsigned `<= 44`
(`'M'`–`'y'`), and dispatches via the second signed 32-bit table at
`0x6078bc` directly to inline return blocks (with `'T'` sharing the
zero-clear return at `+0x1ed` with `last_index_update_time`). The six
multi-byte arms compare consecutive bytes from offset 0 with immediate
constants.

| Length | Table | Slot offset | Code offset | Exact input | Result bytes at +0, +1 |
| --- | --- | --- | --- | --- | --- |
| 1 | `0x6078bc` | +0x00 | +0x03f | `M` | 9, 4 |
| 1 | `0x6078bc` | +0x0c | +0x2b8 | `P` | 9, 2 |
| 1 | `0x6078bc` | +0x1c | +0x1ed | `T` | 9, 0 |
| 1 | `0x6078bc` | +0x7c | +0x2d3 | `l` | 9, 6 |
| 1 | `0x6078bc` | +0x80 | +0x2dc | `m` | 9, 5 |
| 1 | `0x6078bc` | +0x88 | +0x2af | `o` | 9, 8 |
| 1 | `0x6078bc` | +0x9c | +0x2c1 | `t` | 9, 1 |
| 1 | `0x6078bc` | +0xa4 | +0x2ca | `v` | 9, 9 |
| 1 | `0x6078bc` | +0xb0 | +0x2e5 | `y` | 9, 7 |
| 2 | `0x607864` | +0x04 | +0x0f8 | `pc` | 9, 3 |
| 3 | `0x607864` | +0x08 | +0x1f6 | `ltv` | 9, 9 |
| 9 | `0x607864` | +0x20 | +0x21c | `oracle_px` | 9, 8 |
| 12 | `0x607864` | +0x2c | +0x259 | `leg_to_state` | 9, 6 |
| 17 | `0x607864` | +0x40 | +0x048 | `yearly_rate_curve` | 9, 7 |
| 22 | `0x607864` | +0x54 | +0x112 | `last_index_update_time` | 9, 0 |
| Other or mismatch | | | +0x2a6 | | 9, 10 |

The remaining 15 length slots and 36 char-table slots select the default
at `+0x2a6`. Every return sequence stores CL at +1, then 9 at +0.

The [tests](src/tests.rs) cover all 15 accepted inputs across codes 0–9
and default code 10, all 256 one-byte inputs (below `'M'`, every slot in
`'M'`–`'y'`, and above `'y'`), lengths 0–23 across multiple fill bytes,
every proper prefix and suffix, and all 18,870 single-byte substitutions
(including NUL and non-UTF-8 bytes). They also check delimited subslice
matches, case sensitivity, whitespace, non-matching aliases and long
inputs whose low length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows the entry at `.eh_frame_hdr+0x4960c`
to `.eh_frame+0xdb4dc`. The FDE covers `[0x2b98b30, 0x2b98e1e)`,
ending immediately after the final return. The 24-byte `zR` CIE matches
in full. Both FDEs have empty augmentation and no LSDA. The node's
three `DW_CFA_nop` bytes match the object, which has four additional
zero bytes of terminal alignment. The verifier checks those bytes
explicitly. The target codegen unit has no `.gcc_except_table`.

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x13 | `.rodata.target_fn` | −4 | `0x607864` |
| `.text.target_fn` +0x32 | `.rodata.target_fn` | +84 (`0x58 − 4`) | `0x607864` (`0x6078bc` target) |
| `.rodata.target_fn` +4i, i = 0…21 | `.text.target_fn` | code offset + 4i | `0x2b98b30` |
| `.rodata.target_fn` +88+4j, j = 0…44 | `.text.target_fn` | code offset + 4j | `0x2b98b30` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2b98b30` |

The verifier checks the symbol extent, exact relocation set, section
symbols, addends and four raw zero bytes per field. It computes
`S + A − P` in memory. Each jump-table addend includes the slot offset
within its own table because the CPU adds that table's base address to
the loaded displacement. The verifier decodes both LEAs and all 67
destinations independently, checks all 65 multi-byte comparisons, all 9
char-table arms, and all return blocks in both copies, and compares
every byte of the function and both tables. Flipping one bit at `+0x4a`
(the first byte of `yearly_rate_curve`) or `+0x13` (length-table LEA
displacement) in separate copies must produce exactly one mismatch at
the changed offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `c3336bd6710c162b0af7c6a8188a6998680bd62baaa51f36e4922b19332e586a` |
| Target and placed function | `eb113e9a8146855869d9dc46854b39b97ed0c6bba4740aaeee37d027d9d53ab9` |
| Target and placed length table | `efae26c23fb6698d30e414769343f69e432393ecf0df9ac32ba880db18e56a6a` |
| Target and placed char table | `ce8a1c1269afef1d07c08a6cf162591597bdeaf5f1c2742270c9a99932fc94ba` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a
system linker. [check.sh](check.sh) uses only
`/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc`
at `1.95.0 (59807616e 2026-04-14)`. Both builds run under `nice -n 15` with
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.
The node is read as data.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary
directory and compares the entire transcript with `offline.log`.
To regenerate the log and manifest after a change, run
`python3 replay.py record /tmp/neon_758_hl/hl-node`.
