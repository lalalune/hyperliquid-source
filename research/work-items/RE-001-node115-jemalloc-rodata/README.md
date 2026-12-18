# RE-001 #3929 · Which merged jemalloc literals have matching code witnesses?

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, native-libraries. Discovery base fe2c24cc17. Static comparison
of GCC merge units from tikv-jemalloc-sys 0.6.1.

## Evidence

The [prior link](../RE-002-node115-jemalloc-source-link/README.md)
identified 670 live fragments. Two clean builds reproduce all six
merge classes, including their exact linked hashes. The complete live
input fingerprint differs from the prior build. Of 1,125 records,
55 rebuilt code sections fail the unlinked hash check. Exclude those
consumers before using any operands. The [records](records.json) list
their VAs. This replay leaves the cause open.

Across 106 registered FDEs with matching source sections and complete
linked code, 947 PC32 fields establish 563 different fragments. They
give 10,847 raw-equal .rodata bytes without masks. All addresses below
are VAs and equal file offsets for this section. The [compiled
bytes](compiled.bin) follow increasing VA, without inter-fragment fill.

| Input units | Count | Example | Consumer instruction |
| --- | ---: | --- | --- |
| NUL-terminated, alignment 1 | 474 | 0x430e89, 6 bytes | 0x63d574d |
| NUL-terminated, alignment 8 | 77 | 0x9672a8, 173 bytes | 0x63e7340 |
| Fixed widths 2, 4, 8, 16 | 1, 1, 9, 1 | 0x96dc38, 2 bytes | 0x63d9be2 |

The [replay](replay.py) uses the locked archive and the prior LLD probe
with its ten public roots. It checks the earlier placement hypothesis
against each object's SHF_MERGE alignment, symbol offset and bytes, ELF
RELA and linked instruction. Each reference lists the consumer, instruction
VA, raw encoding, displacement offset, addend, effective offset within the
fragment, member, section and source byte offset. Fifteen operands address
interiors. For example 0x63b668a points to 0x4353b7 while 0x63d47cb
and 0x63d57f3 use addend -3 and point one byte later. Count the whole
four-byte fragment once. GNU objdump independently confirms all 947
instructions and effective addresses.

Exclude 46 operands with no decoded disp32 at the field or a single-byte
fragment. In particular a shift of 0x4376fd still reads NUL. Each admitted
unit rejects both one-byte shifts. A one-bit mutation at each distinct first,
middle and last offset gives exactly that difference. The prior probe also
drops one live text input when rallocx is omitted. No additional function,
relocation or descriptor coverage is claimed. The 107 remaining fragments
and the separate switch/table run at 0xb9e110 need further work.

## Reproduce

From the repository root on Ubuntu x86-64, GCC 13.3.0-6ubuntu2~24.04.1,
rustc/cargo 1.95.0, bundled LLD, Python 3.12.3 and Capstone 5.0.7.
The [license](../RE-002-node115-jemalloc-source-link/JEMALLOC-LICENSE)
covers the allocator data. No captured program or linked probe is run.

```sh
p=research/work-items/RE-001-node115-jemalloc-rodata
m=research/work-items/RE-002-node115-native-libs-wave2-census/jemalloc061-stats-prof/Cargo.toml
cargo +1.95.0 fetch --locked --manifest-path "$m" --target x86_64-unknown-linux-gnu
for out in work/jem-a work/jem-b; do
  cargo +1.95.0 build --locked --offline --release --manifest-path "$m" --target-dir "$out" -j5
  python3 -B "$p/replay.py" "$out"/release/build/tikv-jemalloc-sys-*/out > "$out/result"
  cmp "$p/offline.log" "$out/result"
done
objdump -dw --start-address=0x6349360 --stop-address=0x63efd55 artifacts/node/115/hl-node > work/jem-disassembly
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

Use --register with the replay and make catalogue to reproduce registration.
The [log](offline.log) records the live input and data hashes. Neither the
original toolchain nor whole-ELF equivalence is established.
