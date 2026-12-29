# RE-010 — Gas field dispatch at `0x2b987e0`

**0/845 differing bytes** on Linux x86-64 node #115 after placing one
ELF RELA field in the function. The raw rustc function differs in four
bytes. The separate jump table matches **0/132 differing bytes** after
placing all 33 entries. The [offline log](offline.log) records 12 passing
Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its dispatch
table. Rust names and types are inferred. The opaque alternative models
an indirect return. This function only writes the two bytes of `Parsed`.
The full result size and other variants in the original program are unknown.

## Behavior and evidence

RDI points to the result slot. RSI and RDX supply the input pointer and
byte length. The function copies RDI to RAX, subtracts five from the
length and checks the unsigned result against 32. Lengths outside 5–37
go directly to the default. Within that range, a signed 32-bit table
entry selects the block for the length. Each block compares consecutive
bytes, including the last byte, with immediate constants.

| Length | Table offset | Code offset | Exact input | Result bytes at +0, +1 |
| --- | --- | --- | --- | --- |
| 5 | +0x00 | +0x021 | `token` | 9, 3 |
| 7 | +0x08 | +0x245 | `min_gas` | 9, 5 |
| 11 | +0x18 | +0x059 | `end_gas_wei` | 9, 2 |
| 12 | +0x1c | +0x291 | `bucket_guard` | 9, 0 |
| 13 | +0x20 | +0x2f5 | `start_gas_wei` | 9, 1 |
| 37 | +0x80 | +0x0cd | `initial_gas_to_last_auction_gas_ratio` | 9, 4 |
| Other or mismatch | | +0x344 | | 9, 6 |

The remaining 27 slots select the default. A successful `bucket_guard`
clears ECX and uses its own stores and return. The last comparison for
`start_gas_wei` branches to +0x346 on equality and falls through to the
default otherwise. Both return sequences store CL at +1, then 9 at +0.

The [tests](src/tests.rs) cover all seven field codes, lengths 0–38,
every proper prefix and suffix, and all 21,675 substitutions of a single
byte, including NUL and non-UTF-8 values. They also check delimited
subslice matches, case, whitespace, aliases and long inputs whose low
length bytes match a valid name.

## Frame and RELA verification

[compare.py](compare.py) follows the entry at `.eh_frame_hdr+0x49604`
to `.eh_frame+0xdb4c8`. The FDE covers `[0x2b987e0, 0x2b98b2d)`,
ending immediately after the final return. The 24-byte `zR` CIE matches
in full. Both FDEs have empty augmentation and no LSDA. The node's
three `DW_CFA_nop` bytes match the object, which has four additional
zero bytes of terminal alignment. The verifier checks those bytes
explicitly. The target codegen unit has no `.gcc_except_table`.

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | −4 | `0x6077e0` |
| `.rodata.target_fn` +4i, i = 0…32 | `.text.target_fn` | code offset + 4i | `0x2b987e0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2b987e0` |

The verifier checks the symbol extent, exact relocation set, section
symbols, addends and four raw zero bytes per field. It computes
`S + A − P` in memory. The table addend includes the slot offset because
the CPU adds the table base to each displacement. The verifier decodes
the linked LEA and all destinations independently, checks all 85 byte
comparisons and their branches in both copies, and compares every byte
of the function and table. Flipping one bit at +0x23 (the first byte of
`token`) or +0x14 (LEA displacement) in separate copies must produce
exactly one mismatch at the changed offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `7890f0b5d7f0cd2fa34e981ae59d4a1bca94bbb31aefcc005c285635752e59fc` |
| Target and placed function | `7a0a2650faae4a85ceebf4055d0b5c196014ed3aad096e20a93edc6353715a4d` |
| Target and placed table | `ae3aef6a3234f0b3d0aa891ee2cd17f779fa7ced08f94ccbfd416ae2fc1005d3` |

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
