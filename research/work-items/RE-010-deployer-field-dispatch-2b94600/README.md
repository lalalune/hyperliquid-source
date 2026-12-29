# RE-010 — Deployer field dispatch at `0x2b94600`

**0/983 differing bytes** on Linux x86-64 node #115 after placing one
ELF RELA field in the function. The raw rustc function differs in four
bytes. The separate jump table matches **0/76 differing bytes** after
placing all 19 entries. The [offline log](offline.log) records 15 passing
Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its dispatch
table. Rust names and types are inferred. The opaque alternative models
an indirect return. This function only writes the two bytes of `Parsed`.
The full result size and other variants in the original program are unknown.

## Behavior and evidence

RDI points to the result slot. RSI and RDX supply the input pointer and
byte length. The function copies RDI to RAX, subtracts four from the
length and checks the unsigned result against 18. Lengths outside 4–22
go directly to the default. Within that range, a signed 32-bit table
entry selects the block for the length. Length 13 loads byte 0 into ECX
and branches on `'s'` (`+0x384`) or `'f'` (fallthrough `+0x29a`) before
comparing the remaining 12 bytes. Every other active slot compares
consecutive bytes from offset 0, including the last byte, with immediate
constants. Both `fee_recipient` and `override_fee_recipient` map to code 4.

| Length | Table offset | Code offset | Exact input | Result bytes at +0, +1 |
| --- | --- | --- | --- | --- |
| 4 | +0x00 | +0x021 | `name` | 9, 0 |
| 8 | +0x10 | +0x0ed | `deployer` | 9, 2 |
| 9 | +0x14 | +0x225 | `full_name` | 9, 1 |
| 13 | +0x24 | +0x285 (`'f'`) | `fee_recipient` | 9, 4 |
| 13 | +0x24 | +0x285 -> +0x384 (`'s'`) | `sub_deployers` | 9, 6 |
| 14 | +0x28 | +0x319 | `oracle_updater` | 9, 3 |
| 15 | +0x2c | +0x051 | `asset_to_oi_cap` | 9, 5 |
| 22 | +0x48 | +0x143 | `override_fee_recipient` | 9, 4 |
| Other or mismatch | | +0x3ce | | 9, 7 |

The remaining 12 slots select the default. A successful `name` clears
ECX and uses its own stores and return. The last comparison for
`sub_deployers` branches to +0x3d0 on equality and falls through to the
default otherwise. Both return sequences store CL at +1, then 9 at +0.

The [tests](src/tests.rs) cover all eight accepted names across the seven
field codes and default ignore code, lengths 0–23 across multiple fill
bytes, the length-13 first-byte split across all 256 leading bytes,
every proper prefix and suffix (including nested valid suffixes `name`
and `fee_recipient`), and all 24,990 substitutions of a single byte,
including NUL and non-UTF-8 values. They also check delimited subslice
matches, case, whitespace, aliases and long inputs whose low length bytes
match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows the entry at `.eh_frame_hdr+0x494fc`
to `.eh_frame+0xdb0f8`. The FDE covers `[0x2b94600, 0x2b949d7)`,
ending immediately after the final return. The 24-byte `zR` CIE matches
in full. Both FDEs have empty augmentation and no LSDA. The node's
three `DW_CFA_nop` bytes match the object, which has four additional
zero bytes of terminal alignment. The verifier checks those bytes
explicitly. The target codegen unit has no `.gcc_except_table`.

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | −4 | `0x607470` |
| `.rodata.target_fn` +4i, i = 0…18 | `.text.target_fn` | code offset + 4i | `0x2b94600` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2b94600` |

The verifier checks the symbol extent, exact relocation set, section
symbols, addends and four raw zero bytes per field. It computes
`S + A − P` in memory. The table addend includes the slot offset because
the CPU adds the table base to each displacement. The verifier decodes
the linked LEA and all destinations independently, checks all 98 byte
comparisons (including the shared length-13 first-byte switch) and their
branches in both copies, and compares every byte of the function and
table. Flipping one bit at +0x23 (the first byte of `name`) or +0x14
(LEA displacement) in separate copies must produce exactly one mismatch
at the changed offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `bc72a7cc81b9c9616f945ccdf024478174589ca1ab52474abd03d90013f40b3f` |
| Target and placed function | `8eb4f077ce9f805aa3bc71dcb799d20156df5ee11950bb9e62fe6f4ee2c5de2b` |
| Target and placed table | `a94d73c46eb6954696714d555551b1d08f03c7a029a55cac22237ee25b772f3d` |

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
