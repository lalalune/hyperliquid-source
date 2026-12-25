# RE-012 #3921 · InfoRequest diagnostic name lookup

Component `info-api`, Linux x86-64 node #115 only. Target
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `ad09a43daae7968257e53642b9a83bf38569deaf`.
The shared checkout moved from `c46f43fc0e5afb0a7209083e0039c82aabd73194`
during discovery. The tested base reports 576 Info API windows, 272,690 bytes
and 3/4 gates. Offline only. No live issue or PR query, submission or registry edit.

Can a Rust build predict all 55 dynamic relocations of the name lookup,
including the two unresolved code references? [Batch 9](../RE-015-node115-info-api-identity-batch-9/)
checked names against source rows and the two code destinations against
preassigned VAs. The registered `node115-info-api-i3921-2ed5280` body in
`research/byte-windows.json` agreed at 38/46 bytes before placement.
Here the compiler object reproduces that exact original body. Linking it
reproduces **46/46 code bytes and 3,726/3,726 data bytes** with no masks.

## Evidence

- Change types: non-ui
- Test results: Two clean single-job builds produced identical object and
  linked ELF hashes. All five ranges matched. The alternate build and 1,803
  one-bit mutations were rejected. See [validation.log](validation.log).
- Proof of change: [records.json](records.json) contains input hashes,
  the generated linker script, object code and relocations, FDE, CIE,
  raw differences, section boundaries and 55 slot-to-string bindings.
  [linked.bin](linked.bin) concatenates the five actual linker outputs in
  table order. Replaying checks the entire file against fresh output.
- Runtime logs: [validation.log](validation.log) records the offline commands,
  target hash, xrefs, controls and registry audit. Neither ELF was executed.

| ELF VA, end exclusive | Output | Raw bytes |
|---|---|---:|
| 0x64132d..0x641923 | .rodata, 55 concatenated diagnostic strings | 1,526 |
| 0x641928..0x641ae0 | .rodata, 55 little-endian lengths | 440 |
| 0x6460d58..0x6460f10 | .data.rel.ro, 55 zero-filled pointer slots | 440 |
| 0x8bff8..0x8c520 | .rela.dyn, 55 consecutive Elf64_Rela entries | 1,320 |
| 0x2ed5280..0x2ed52ae | .text, one existing accessor | 46 |

The header row at 0xbf2a64 points to FDE 0xda1fc4. Its CIE at 0xca6ed8
specifies signed PC-relative four-byte locations. The FDE supplies the
46-byte extent. At 0x2ed5297 and 0x2ed52a2 the RIP-relative LEAs address
lengths and pointers respectively. Both subsequent loads scale the same
index by eight. RDX returns length and RAX the pointer. There are no calls.

## Implementation and comparison

[names.rs](names.rs) uses the MIT batch-9 request and file-query enums
without derives and its ordered request list. The probe computes static
labels with `concat!` and `stringify!`. The `usize` tag indexes arrays
of lengths and first-byte references. An extra public accessor exposes
the array address to the compiler and linker garbage collection removes
that accessor. Omitting it with `--cfg relative` gives a 49-byte function
and 220-byte relative table, reproducing the failed representation.
The Rust model returns a pointer and length pair. The original Rust types
and optimization decisions remain inferred.

Placement uses target layout observations, independently of both LEA
displacements and the 55 addends. Only one concatenation of the first two
labels occurs in .rodata. Aligning the end of the source-derived name run
to eight gives the length base. The five alignment bytes are excluded.
The 440 zero bytes followed by the neighboring 24-byte tuple
`(0u64, 37u64, 433u32, 18u32)` occur once in .data.rel.ro. This last
anchor uses the on-disk zeros, so the useful pointer evidence is in the
relocations. No target bytes are supplied to the compiler or linker.

The object's two PC32 fields at +26 and +37 carry addend -4. Each
R_X86_64_64 relocation names its own compiler string with zero addend.
LLD emits 55 R_X86_64_RELATIVE entries. Their full offsets, types and
addends match the target, as do the bytes of each referenced slice.
The first slot names 0x64132d and the last names 0x641909. The verifier
flips a bit in every label byte, each length and pointer word, each
of the three fields of every relocation and both PC32 operands.

## Reproduce

From repository root, Linux x86-64, Python 3.14.10, installed rustc
1.95.0 (59807616e) and its rust-lld 22.1.2. No Cargo dependencies or
lockfile for this standalone probe. Scratch stays in the assigned work directory.

```sh
p=research/work-items/RE-012-node115-i3921-pair-b
mkdir -p work/i3921-pair-b
sha256sum artifacts/node/115/hl-node
TMPDIR=$PWD/work/i3921-pair-b python3 -B "$p/verify.py" --audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--record` to regenerate the three evidence files. Omit `--audit` to
replay independently of later registry changes. In separate scratch
directories the verifier invokes the following commands, with rust-lld
from the pinned sysroot. The control adds `--cfg relative` and skips linking.

```sh
rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=1 --emit=obj names.rs -o names.o
rust-lld -flavor gnu --threads=1 -pie -e info_name --gc-sections -T name.ld names.o -o names.elf
```

## Results and limitations

The audit found zero overlaps in 33,149 data registry rows. The repository's
`compare_data` accepted three [candidate ranges](candidates.json) totaling
3,286 bytes. It rejects the entirely relocated 440-byte array with
`No comparable non-relocation data bytes`. That array remains evidence only.
No new code extent, gate change, runtime validation or whole-module identity
is claimed. Repository-wide checks belong to the coordinator. Next compare
the separate wire-name slice array at 0x643a9e0 and its pooled string addends.
