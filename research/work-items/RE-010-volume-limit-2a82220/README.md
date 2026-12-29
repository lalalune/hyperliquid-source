# RE-010 — Volume-dependent limit at `0x2a82220`

**0/914 differing bytes** on Linux x86-64 node #115 after placing 27
ELF RELA fields. The raw object differs in 106 bytes. The [offline log](offline.log)
records 17 passing Rust tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The FDE at `.eh_frame+0xd4270` (VA `0xd7b148`) covers the whole range
`[0x2a82220, 0x2a825b2)`, including the cold paths after the return.
The CIE uses `zR`. The FDE has no LSDA. The generated CIE and complete
call-frame instruction stream match.

## Behavior and evidence

1. Copy a 20-byte address from action +1 for tags 0 and 2. Tag 1 takes
   the address at +0xc8 through the pointer at action +8. Look up the
   address and read an unsigned word at result +0x20.
2. Return `Allow` for values below 1,000, a set tag-1 exemption at +0xb8,
   or an all-FF address. Otherwise tag 2 returns `Limit`. Tag 1 requires
   a clear flag at +0xa0. Tag 0 follows the pointer at +0x18 and requires
   a clear flag at +0x31 and mode 2 at +0x19.
3. A positive address predicate selects a limit of 10,000. Otherwise
   iterate the groups at exchange +0x7c0 with stride 0x510, probing
   group +0x60. Add each pair at +0x50 and +0x58, then add the pair
   at +0x40 and +0x48 from the global lookup at exchange +0x3f0.
   Both probes eagerly evaluate a lazy default with zero volumes.
4. Each sum saturates at `u64::MAX` and reports overflow with code 0.
   The location records name `impl_ntl.rs`, `scaled_vlm.rs` and
   `raw_vlm.rs`. Only the scaled total affects the ordinary limit,
   `1000 + min(scaled / 500_000_000, 4000)` using integer division.
   Values strictly below the limit return `Allow`.
5. The caller at `0x23e8b0b` tests for `0x800000000000001b` (`Allow`)
   and copies 32 bytes on the other path. The [Rust function](src/main.rs)
   writes only the discriminant. The other tag is `0x8000000000000018`
   (`Limit`). There is no owned error or drop path here.

Only `target_fn` is claimed byte-exact. Names, field meanings, flag types
and the interpretation of the two tags are inferred. External callees are
stand-ins. The [tests](src/tests.rs) use linear searches and [local fixtures](tests/fixtures.rs)
for the predicate and reporter. The node is read only as data.

## RELA placement

Offsets are relative to `target_fn`. The [verifier](compare.py) pins the
object symbol, every relocation, the called functions' FDEs, the constant
mask, lazy data and `.rela.dyn` destinations. It checks each opcode and
four raw zero bytes, then writes signed `S + A - P` from the table.
Linked displacements are decoded separately to validate destinations.
For the state words, the effective addresses are the static bases plus
0x78 and 0x50. Rustc shares one `once.rs` location symbol here. The node
has two copies, so the table maps each site to its own copy and the
verifier checks both records and their file pointers.

| Field offsets | Type | Role | S or GOT slot → callee | A |
| --- | --- | --- | --- | --- |
| +0x053 | PLT32 | Record lookup | `0x2a8a770` | −4 |
| +0x086 | PC32 | Address comparison mask | `0x453b70` | −4 |
| +0x0ea | GOTPCREL | Address predicate | `0x64e5ae8 → 0x421a520` | −4 |
| +0x16c | PLT32 | Group lookup | `0x4716be0` | −4 |
| +0x175, +0x1db | PC32 | Group default state | `0x64fda80` | +0x74 |
| +0x183, +0x1c5 | PC32 | Group default | `0x64fda80` | −4 |
| +0x1ec | PC32 | Group vtable | `0x648c498` | −4 |
| +0x1f3 | PC32 | Group once location | `0x648c4c0` | −4 |
| +0x1f9, +0x346 | GOTPCREL | Once call | `0x64df9f0 → 0x5c87d50` | −4 |
| +0x20c, +0x23b | PC32 | Group overflow location | `0x6493948` | −4 |
| +0x212, +0x244, +0x35d, +0x386 | GOTPCREL | Overflow reporter | `0x64e4ea8 → 0x4524e40` | −4 |
| +0x292 | PLT32 | Global lookup | `0x4716cc0` | −4 |
| +0x298, +0x325 | PC32 | Global default state | `0x64fd958` | +0x4c |
| +0x2a6, +0x30f | PC32 | Global default | `0x64fd958` | −4 |
| +0x32c | PC32 | Global vtable | `0x6476b20` | −4 |
| +0x333 | PC32 | Global once location | `0x6476b48` | −4 |
| +0x355 | PC32 | Scaled overflow location | `0x6492e68` | −4 |
| +0x37b | PC32 | Raw overflow location | `0x6483fe0` | −4 |

All 914 bytes are compared. Independent copies each have a bit flipped
at the call opcode +0x52 or the GOT displacement +0xea. Each comparison
must reject exactly the mutated offset.

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc | `ade53516442180b9c1672c233eb6001dac64127304b95514d1576f4c388d67d1` |
| Target and placed | `7e3c0fe5a30e8311ebe21551b701b6b79833ce2fb1cc57d9841345519a2e7fc6` |

## Offline reproduction

Run from this directory with Bash, Python 3.10+, GNU utilities, a system
linker and `/tmp/neon_762b/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc`
(`rustc 1.95.0 (59807616e 2026-04-14)`). The [build script](check.sh)
uses `nice -n 15` and `--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16`
for both the object and tests.

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```

[Replay](replay.py) checks the manifest, rebuilds in a temporary directory
and compares the entire transcript with `offline.log`. To regenerate the
log and manifest, run `python3 replay.py record /tmp/neon_758_hl/hl-node`.
