# RE-007 #3916 Mark-list clear on Linux x86-64 #115

Can independent Rust close the 405 versus 412 byte extent mismatch for
`node115-risk-mark-clear-366cc80`? Valid on main
`fb70a31a1abb64d7b659372828a5ff54f225d06f`. The local
RE-007-node115-leverage-aggregate-source README links lalalune/hyperliquid-source
issue 3916. RE-007-node115-risk-mark-clear identifies this item and the current
catalogue still records unequal extents. No hosting lookup. Target
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The seed catalogue has no address seeds.

## Observations and inference

The indexed caller 0x447ab80..0x447aded calls 0x366cc80 at 0x447ad3a.
The target FDE at 0x11ee2e4 covers 0x366cc80..0x366ce1c including cleanup.
The entry copies +0x48, resets the +0x18 vector to (0,8,0), and walks
16-byte rows. The loop writes 1 and the saved byte to adjacent stack
slots, formats with the literal at 0x43af28 and appends 24-byte values
through +0x50. Normal and unwind cleanup use GOT 0x64df4a0 with zero flags.

The earlier MIT layout and Display code in src/node115-risk-mark-clear/src/lib.rs
is reused by path. The new Rust body models both loop-local copies and marks
the offset mapping arm cold to reproduce block placement. This is a codegen
choice, with no claim about runtime frequencies. The object-only allocator
models jemalloc sized release through external ABI declarations. Tests use
the standard allocator. No target or unresolved object is executed.

New result is a complete 412-byte STT_FUNC, 370 raw equal bytes, 40 bytes
of ELF relocation fields (ten four-byte displacements), and two other
differences. At +0x8d the target compares unsigned key > 9999 and the build
uses key >= 10000. These predicates agree for every u64 and branch to
0x366cd20. The remaining mapping adds 100000 through 99899999 and yields
u32::MAX above it. No branch normalization. records.json lists raw differences
as decimal offset, target byte, object byte. Resolved addresses denote the
displacement destinations including GOT slots. offline.log also reports their
relative relocation addends. Helper identity, linked bytes, CFI, LSDA and
whole-node equivalence remain unproved. candidate.json replaces the same ID
only after coordinator review. No gate changes.

## Offline replay

From the repository root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 (59807616e), GNU binutils 2.42 for inspection. replay.py invokes
rustc directly with edition 2021, -O and overflow checks enabled, checks
the FDE and caller, runs source tests, compares the object and verifies
the committed records. Controls flip entry, both branch differences,
offset arithmetic and unwind code, then truncate the body.

```sh
p=research/work-items/RE-007-node115-m-risk-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
```

Initial inspection ran `make doctor` and `make verify` on bf0aa9064.
Imports passed and packet verification stopped on the preexisting
tools/elf_index.py digest mismatch. Full catalogue checks are centralized.
