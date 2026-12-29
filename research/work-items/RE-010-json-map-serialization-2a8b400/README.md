# RE-010 — JSON map serialization at `0x2a8b400`

**0/1,118 differing bytes after ELF RELA placement** on x86-64 node #115.
The raw rustc function differs in 139 bytes. The FDE at `.eh_frame+0xd4698`
covers exactly `[0x2a8b400, 0x2a8b85e)`. The `zR` CIE and call-frame
instructions match. This function has no LSDA or exception table.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
Only [`target::serialize`](src/main.rs) is claimed byte-exact. Names, field
meanings, type projections and error representation are inferred. External
callees are stand-ins. The [fixtures](tests/fixtures.rs) record calls and
emit placeholder values. They do not reproduce the node's full JSON output.

## Behavior

The function checks depth at serializer +0x18 for overflow, increments it,
clears the flag at +0x20 and appends `{`. The stack map starts with tag 0,
state 1 and a serializer pointer at +8. For `ctx`, `cls`, `scl` and `ftr`,
it calls the key writer, panics on tag 1, appends `: `, calls the value
writer and sets the flag on success. Each of the five appends can call
the same reserve helper.

The remaining writers take the map. After `chn` succeeds, a nonzero tag
returns the syntax helper's error with code 10 and two zero arguments.
Every nonzero writer result returns immediately. After `aux` succeeds,
the function calls `finish` and clears EAX. The [15 tests](src/tests.rs)
exercise these branches, field addresses, layouts and capacity boundaries.

## SHA-256

| Input | Digest |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw `.text.serialize` | `4c02749fd89d92d2406a26b54e6a3dc06cba72e9f01fb498b2cb79787fc1ec12` |
| Target function | `1f43537a883564b50e84ab6162d2966eaf66143c6f162e9babcf0be76e1d05f1` |
| Placed function | `1f43537a883564b50e84ab6162d2966eaf66143c6f162e9babcf0be76e1d05f1` |

## Text RELA table

Offsets are hexadecimal displacement positions relative to `serialize`.
All 38 addends are −4. The [verifier](compare.py) checks the symbol extent,
each relocation's offset, type, full symbol name and addend, the opcode
and four raw zero bytes. Placement uses `VA + addend - (0x2a8b400 + offset)`
with the listed slot VA for indirect calls. A separate check decodes the
node instruction and compares its destination to the table.

| Offset(s) | Kind | Role | VA or GOT slot → destination |
| --- | --- | --- | --- |
| 054 | PC32 | `ctx` literal | 0x604fb8 |
| 061, 0c6, 12f, 198 | PLT32 | key | 0x26077c0 |
| 0a4 | PLT32 | ctx | 0x276a740 |
| 0b9 | PC32 | `cls` literal | 0x604fbb |
| 10d | PLT32 | cls | 0x2563e90 |
| 122 | PC32 | `scl` literal | 0x604fbe |
| 176 | PLT32 | scl | 0x22e6ba0 |
| 18b | PC32 | `ftr` literal | 0x604fc1 |
| 1df | PLT32 | ftr | 0x28b7980 |
| 1fc | PLT32 | ust | 0x2b6ec80 |
| 214 | PLT32 | chn | 0x2b6eaa0 |
| 235 | PC32 | `pdl` literal | 0x604fca |
| 242 | PLT32 | pdl | 0x25a2440 |
| 25a | PLT32 | ua_r | 0x2b6ec40 |
| 272 | PLT32 | blp | 0x2b6e900 |
| 28a | PLT32 | qus | 0x2b6e9d0 |
| 2a2 | PLT32 | ctr | 0x2b6ed50 |
| 2ba | PLT32 | uac | 0x2b6eb70 |
| 2d2 | PLT32 | vlt | 0x2b6ee60 |
| 2ea | PLT32 | hcm | 0x2b6e830 |
| 302 | PLT32 | pmu | 0x2b6ee20 |
| 31a | PLT32 | msc | 0x2b6eee0 |
| 335 | PLT32 | aux | 0x2b6eea0 |
| 346 | PLT32 | finish | 0x2b6efb0 |
| 354 | PC32 | panic message | 0x5f2167 |
| 35b | PC32 | ser.rs line 664, column 42 | 0x6433bb0 |
| 366 | GOTPCREL | invalid_state | 0x64df730 → 0x1680e60 |
| 384, 3a8, 3cf, 41a, 441 | PLT32 | RawVecInner reserve | 0x231e050 |
| 3f3 | GOTPCREL | syntax | 0x64e0b08 → 0x5c54800 |
| 454 | PC32 | ser.rs line 2022, column 9 | 0x644a978 |
| 45a | GOTPCREL | add_overflow | 0x64df520 → 0x1681da0 |

The object also has two absolute 64-bit source pointers at offset 0 of
the location records and one PC32 reference to `.text.serialize` at
`.eh_frame+0x20`, all with addend 0. The verifier checks both records
and all seven literals in both files, including the source path at
`0x449ad3`. It checks the three slots and two pointers in `.rela.dyn`,
all 23 callee FDE ranges and the complete function bytes. Independent
one-bit flips at +0x345 and +0x45d must each fail at exactly that offset.

## Offline reproduction

Run from this directory with Bash, GNU utilities, Python 3.10+ and a
system linker. [check.sh](check.sh) pins
`/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc`
(`rustc 1.95.0 (59807616e 2026-04-14)`). Both builds use `nice -n 15`
and `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary directory,
runs the tests and compares the transcript with [offline.log](offline.log).
The node is read only as data. To regenerate the log and manifest after
a successful check, run `python3 replay.py record /tmp/neon_758_hl/hl-node`.
