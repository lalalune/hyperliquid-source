# RE-010 — Key hashing at `0x2ac9d20`

**0/701 differing bytes** on Linux x86-64 node #115 after placing four
rustc ELF RELA fields. The raw object differs in 14 bytes. The
[offline log](offline.log) records 12 passing Rust tests and two
rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Only [`target_fn`](src/main.rs) is claimed byte-exact. Names, types and
field meanings are inferred. The pinned standard library's
`DefaultHasher::write` stands in for the external callee at both call sites.

## Behavior and evidence

1. A 32-bit mode at state +0 selects keyed SipHash-1-3 when equal to 2.
   The two seed words at +8 and +16 initialize the hasher. All other
   modes use FNV-1a with basis `0xcbf29ce484222325` and prime
   `0x100000001b3`. Both paths return the low 15 bits.
2. Both hash an eight-byte little-endian tag, zero or one according to
   whether the first key word is zero or nonzero. A nonzero word selects
   a slice with pointer at +8 and length at +16. Its bytes follow the
   tag without a length prefix or terminator. An empty slice contributes
   only the tag.
3. A zero word selects a fallback byte at +8, zero-extended to eight
   bytes and hashed after tag zero. The [tests](src/tests.rs) model
   `None` as `Code(0)` and also exercise nonzero codes. A plain
   `Option<&[u8]>` would miss this payload. The FNV multiplication by
   `0x1efac7090aef4a21` folds eight prime factors modulo 2⁶⁴.

The [verifier](compare.py) checks the symbol extents and both frame
records against the node's `.eh_frame_hdr` and `.eh_frame`. The target
FDE at +0xd6a84 covers `[0x2ac9d20, 0x2ac9fdd)`. The callee FDE at
+0xd6fc0 covers `[0x2b41610, 0x2b417e7)`. Both share the matching
`zR` CIE, have empty augmentation and match the complete rustc
call-frame programs. Neither has an LSDA. The object has no
`.gcc_except_table` section.

| Text field | Kind | Symbol | Addend | Linked VA |
| --- | --- | --- | --- | --- |
| +0x021 | PC32 | `.LCPI1_0` | −4 | `0x4522f0` |
| +0x034 | PC32 | `.LCPI1_1` | −4 | `0x4511c0` |
| +0x077 | PLT32 | Writer section | −4 | `0x2b41610` |
| +0x13d | PLT32 | Writer section | −4 | `0x2b41610` |

The verifier pins the full writer section name and both PC32 frame
relocations at `.eh_frame` +0x20 and +0x44 with addend zero. It checks
each XOR constant in both `.rodata.cst16` and the node's `.rodata`.
Each text field must have the expected opcode and four raw zero bytes.
The linked displacement is decoded independently to check the VA.
Placement uses only `VA + addend − field address`. All 701 bytes count.
Separate copies with one bit flipped at +0x76 (call opcode) and +0x34
(PC32 displacement) must each fail at exactly that offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc | `88e009379752c5124d0067ee238192d78216dd5aafdc6ab133cdd8efc66a116d` |
| Target and placed | `d93e906ec691ab3f9fde750d6b9eae163311fe9320399dc12888764ed0fbad5d` |

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+, a system
linker and rustc 1.95.0 (59807616e 2026-04-14) for x86_64-unknown-linux-gnu.
[check.sh](check.sh) honors `RUSTC`, then the pinned compiler, then PATH.
Both builds use `nice -n 15` and
`--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary
directory and compares the complete transcript with `offline.log`.
The node is read as data. To regenerate the log and manifest after a
change, run `python3 replay.py record /tmp/neon_758_hl/hl-node`.
