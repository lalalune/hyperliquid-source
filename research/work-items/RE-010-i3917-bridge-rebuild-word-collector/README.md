# RE-010 #3917: bridge word collector and independent call binding

- Component: bridge; Linux x86-64 hl-node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `8c8afa0b9`; final overlap review against `51380396669285a5593aaed6525116922d3c9dec`
  found only unrelated Bridge2 checkpoint scalars and MessagePack event hosts. Catalogue seed candidates are empty;
  authenticated FDEs and existing bridge packets supply the address leads.
- Scope: ABI word collection only. No signing, hashing, captured execution,
  emulation, network activity, or acceptance-gate change.

## Missing proof and implementation

The earlier [word-flatten packet](../RE-005-node115-bridge-word-flatten/README.md)
covered the two-word case with inactive endpoint fragments. The
[domain-separator packet](../RE-005-node115-domain-separator/README.md)
retained a compiler-produced full collector, but its relocation comparison used
recorded target destinations. This increment extends the owned collector API to
valid partially consumed front/back words and independently resolves eight of
ten object relocation fields with the entire compared target FDE hidden from
the resolver. This is additional dependency/call-binding evidence, not newly
reconstructed first-party machine-code bytes.

`src/node115-bridge-word-flatten/src/lib.rs` exposes `WordBytes` and
`collect_remaining`, using licensed Rust alloc collection through independently
authored glue. The existing 52-byte input encoder now uses that owned-word path.
The source API does not promise the captured native iterator layout.
No arbitrary raw iterator descriptors are accepted.

## Original observations

All addresses are ELF virtual addresses. The FDE is
`0x169bf30..0x169c18a` (602 bytes), file offset `0x169af30`.
`observations.asm` retains only this bounded original disassembly; misleading
nearest exported C++ labels from objdump are not function identifications.
`records.json` contains the FDE/CIE/LSDA records, complete decoded branch edges,
caller instructions, helper identities and hashes. The two caller edges are
`0x4302cd0..0x4302e41 -> 0x169e350..0x169e59b -> collector`.

| Offsets / range | Observation |
| --- | --- |
| input +0, +8, +16 | Front fragment flag and consumed/live endpoint indices |
| input +56, +64, +72 | Back fragment flag and endpoint indices |
| input +112, +120, +128, +136 | Owned-word allocation, current pointer, capacity in words, end pointer |
| `0x169bf85..0x169bf9d` | Two unsigned length-addition overflow branches |
| `0x169bfa7..0x169bffc` | Reject negative signed allocation size; zero length uses pointer 1; otherwise allocate output bytes |
| `0x169c004..0x169c068` | Copy remaining front bytes when active/nonempty |
| `0x169c080..0x169c0a2` | Copy each complete word in two 16-byte pieces, advancing by 32 |
| `0x169c0a2..0x169c0c4` | Release original allocation using capacity shifted left five |
| `0x169c0c4..0x169c112` | Append remaining back bytes |
| `0x169c117..0x169c122` | Return output capacity, pointer, live length at +0/+8/+16 |
| `0x169c15b..0x169c18a` | Cleanup and imported unwind continuation |

The front/middle/back interpretation combines those instructions with the
compiler specialization `Flatten<IntoIter<[u8;32]>>`. Valid iterator invariants,
successful allocation and ordinary byte-copy behavior are assumptions for the
Rust behavior claim. Allocation failure and panic/unwind behavior are inspected
statically, not exercised as execution equivalence.

## Compiler comparison and controls

The retained source body is the unchanged 602-byte slice at offset 4110 in the
prior `rebuilt.hex`; its recorded hash is checked before use. Its provenance is
the prior offline locked ethers-core/ethabi ThinLTO reachability build, not newly
compiled in this packet. Rust alloc/core retain MIT OR Apache-2.0 terms.
`collector.rs` and `allocator.rs` are new MIT comparison harnesses. The latter
is only an allocator call-shape adapter; its unresolved jemalloc functions are
never executed. It is not an allocator reconstruction.

`verify.py` blanks all 602 target bytes before resolving helpers, GOT slots,
imports, PLT entries and metadata candidates. It discards prior target-derived
relocation destinations. Four helper bodies are checked against disjoint
registered hashes and FDEs; imports use ELF symbol/relocation records.

- Original compiler object versus target: **562/602 bytes equal**.
- Eight independently bound call fields: **594/594 bytes equal outside two
  unresolved PC32 data fields**, offsets 516 and 523, four bytes each.
- Sixteen duplicate literal addresses and three duplicate full Location records
  leave 48 possible placements. All are retained. Exactly one gives 602/602;
  selecting it by comparison is **conditional**, not independent raw identity.
- `conditional-placed.hex` is compiler bytes plus explicit RELA calculations;
  no opcode bytes are transplanted. It is comparison output, never executed.
- Two fresh minimal rustc 1.95 builds agree at **606 bytes**, versus 602 target
  bytes. `fresh.hex` preserves this failed candidate without padding/truncation.
  The original larger optimization context remains unreproduced here.
- Twenty-five rejection controls cover each destination shifted both ways,
  opcode corruption, truncated body, overlapping/out-of-range fields and
  truncated input digest. These test comparator sensitivity, not target runtime.

`semantics.rs` checks 15,845 combinations of front/back consumption across
zero through four distinct-byte words, plus alternating consumption through
exhaustion. Expected output is an independently indexed byte sequence; this
catches omission, reversal and duplicated endpoints. Three existing crate tests
cover input ownership, all 52 byte positions and allocation-unit distinctions.
These are reconstruction tests supported by static observations, not differential
execution against the captured artifact.

## Reproduce and validation

Run from the assigned Linux checkout, with no more than two build jobs:

```sh
p=research/work-items/RE-010-i3917-bridge-rebuild-word-collector
make doctor verify > work/worker32-doctor-verify.log 2>&1
bash "$p/build.sh"
bash "$p/test.sh"
python3 "$p/verify.py"
make reproduce > work/worker32-reproduce.log 2>&1
```

Tools: rustc 1.95.0 (`59807616e`, LLVM 22.1.2), x86_64-unknown-linux-gnu,
GNU objdump 2.42, Capstone 5.0.7, pyelftools 0.33. Build flags and complete
commands are in `build.sh`/`test.sh`; builds are sequential and cargo uses two
jobs, offline and locked. Only authored test executables run. `validation.txt`
retains focused output; baseline doctor/verify and inventory reproduction passed.
No dependency source, imported evidence, registry or generated file was changed.
Coordinator owns full-suite/catalogue validation.

Remaining gaps: two independently ambiguous data placements; a fresh matching
602-byte specialization; transitive allocator/helper identity, LSDA semantics,
full native ABI integration and whole-ELF identity. The next bounded question is
whether the original licensed dependency build context reproduces this collector
without target-selected panic metadata. No full bridge identity claim or gate
credit is requested.
