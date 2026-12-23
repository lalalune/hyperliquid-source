# RE-006 #3915 · TWAP cursor failure paths

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 78ecc080a1b7b2ac84fa3c6fef07ddc844cb374d. MIT replay. Rust
sysroot retains its upstream MIT/Apache-2.0 terms. Can the two
Location operands of both consuming cursors be distinguished and
traced through the actual Rust panic callees?

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.32,
Capstone 5.0.7, GNU ar 2.42, rustc 1.95.0. No target execution.

```sh
mkdir -p work
p=research/work-items/RE-006-i3915-twap-secondary
d=$p/cursor-panic
PYTHONPATH=work/elf3915:$p/ring-call-closure:$p/removal-unwind:$p/demotion-thin:$p/cursor-layout python3 -Bu "$d/trace.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to regenerate trace.json. Two clean [cursor builds](../cursor-layout/README.md)
reuse the source pins and two-unit ThinLTO flags in cursor.py. The
three core bodies come from one pinned, precompiled rustc sysroot
archive. See trace.json for member and archive hashes.

## Evidence and comparison

The preceding comparison placed references using target addresses.
This checks the referenced contents and follows the actual compiler
symbols through each subsequent call. All coordinates are ELF VAs,
ends exclusive from .eh_frame. No masks or byte substitutions beyond
RELA placement. The paths arrays give field offset, LEA VA, Location VA,
call VA, GOT slot and resolved destination for each site.

Both 0x51e11e0 and 0x51e78c0 have 488d3d at +908 and +923 followed
by ff15 at +915 and +930. Compiler R_X86_64_64 references in the two
24-byte records select the same 95-byte navigate.rs slice as target
RELATIVE addends to 0x43a956. All 48 bytes match on disk, including
zero pointer placeholders. 0x64a36e8 encodes line 600 column 48 and
0x64a37a8 line 198 column 39. The other cursor GOT slot 0x64df4a0
resolves to 0x635de30 for sized deallocation.

| Incoming slot | Symbol inferred from core | Target extent | Raw | Placed |
|---|---|---|---:|---:|
| 0x64df830 | unwrap_failed | 0x1680c10..0x1680c29 | 17 | 25 |
| 0x64df730 | panic | 0x1680e60..0x1680e72 | 14 | 18 |
| 0x64df6b8 | panic_fmt | 0x1680e80..0x1680eac | 40 | 44 |

The first body moves the incoming Location from rdi to rdx (4889fa)
before loading the 43-byte message at 0x46e992. All message bytes
agree. The last indirect call at 0x1680ea6 uses 0x64e1f30 with
RELATIVE addend 0x5c826c0. The compiler names rust_begin_unwind.
[trace.json](trace.json) preserves all 71/87 raw and 87/87 placed
results using destination minus four minus field VA for PC32 and
GOTPCREL. [offline.log](offline.log) records two matching traces.
Single-byte low-bit mutations of bodies, records, filename and message,
swapped records and a one-byte path shift all break equality.

## Limitations

All three node115-std bodies and the four data extents already have
catalogue coverage. No duplicate registration or gate. No assertion
that valid TWAP input triggers either panic. No allocator body,
rust_begin_unwind body, vtable, tracker or ELF identity claim.
Next isolate the outer user-map cursor reached when pruning an account
and test whether it selects the same records.
