# RE-002 #3929 · Link the two std panic counters for #115

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e1230c9afd9a0949e8b7d14d288829047341f83f. Foundation allocation,
rust-std dependency only. Can the two callers independently place the
TLS count, its adjacent flag, the shared counter and both callee FDEs?

## Evidence

Change types: non-ui

Proof of change: Two previously unregistered .text FDEs reproduce
unmasked in [linker output](linked.bin). Coordinates are ELF VAs and
byte offsets. The two bytes of inter-function alignment are excluded.

| Function | ELF VA | File offset in linked.bin | Before link | After link |
| --- | --- | ---: | ---: | ---: |
| is_zero_slow_path | 0x5c9f140 | 0 | 10/14 | 14/14 |
| increase | 0x5c9f150 | 14 | 35/50 | 50/50 |

[Replay](replay.py) compares the whole default_hook FDE at 0x5c9b059
and panic_with_hook at 0x5c9b316 against the same Rust standard library
object as the callees. The caller comparisons use four-byte PC32, PLT32,
GOTPCREL and TPOFF32 fields. [Records](records.json) retain the original
source sections, names, relocation types, addends, offsets and raw differences.
Both caller comparisons agree outside the recorded fields.

The default hook has LOCAL_PANIC_COUNT at +0x21 with addend zero.
The panic hook references its flag at +0xd5 with addend eight. Both
yield TP−1120 for the base. This confirms the
[earlier inference](../RE-002-node115-sysroot-residual-census/README.md).
The global counter reference at default_hook +0xac resolves to GOT
0x64dfe90 with RELATIVE addend 0x6500090 in .bss. The indirect calls
with fields at +0x12f and +0x2d respectively resolve through slots
0x64e06b0 and 0x64ec948 to the measured entries.

[Layout](layout.ld) places the actual 16-byte Rust TLS symbol 512 bytes
into the 1,632-byte .tbss. The surrounding zero-fill space constrains
the offset only. The script places the eight-byte shared symbol and GOT
slot independently of the two measured bodies. GNU objcopy selects the
four compiler sections with their symbols and relocations. rust-lld
applies one GOTPCREL and four TPOFF32 fields. An independent calculation
checks the entire link output with no masks. Moving the TLS variable
eight bytes changes just offsets 5, 33, 45 and 54 in linked.bin.
Moving the GOT eight bytes changes just offset 17.

Test results: [Offline log](offline.log) covers two identical ThinLTO
objects, both links and shifted controls, plus 15 focused tests including
a redirected caller, wrong TLS symbol and wrong addend.

Runtime logs: [Offline build and comparison](offline.log). Only static
target reads. Neither the probe nor the isolated link image runs.
The probe uses only the pinned rustc sysroot. The std excerpts retain
Rust's MIT OR Apache-2.0 terms, revision
59807616e1fa2540724bfbac14d7976d7e4a3860.

## Replay from the repository root

Linux x86-64, Python 3.12.3, pyelftools 0.33 for object extraction,
binutils 2.42, Rust 1.95.0 and bundled LLD 22.1.2.

```bash
set -eu
p=research/work-items/RE-002-node115-elf-panic-tls
(cd "$p" && sha256sum -c MANIFEST.sha256)
for name in first second; do
  out=work/elf-panic-$name
  mkdir -p "$out"
  rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Ccodegen-units=1 --out-dir "$out" "$p/probe.rs"
  sha256sum "$out"/*.std-*.o
done
python3 -B "$p/replay.py" work/elf-panic-{first,second}/*.std-*.o
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_elf_panic_tls_115.py tests/test_elf_poll_unwind_115.py tests/test_elf_serde_identifiers_115.py tests/test_elf_relro_lsda_115.py
```

With no arguments replay checks the archived comparison. Passing --write
with both input objects regenerates the JSON and binary. The probe roots
retain threading, channel and hash state. No integrated node, complete
TLS layout, runtime panic behavior or gate change is claimed. Next check
the channel waker's TLS identity against the .tdata initializer.
