# RE-011 · node #115 · JournalInner::tstore at 0x5464420

Linux x86-64 `hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet covers the second transient-storage writer identified in
[the earlier revm-context packet](../RE-002-i11389-p06-revm-tstore/README.md).
It adds one standalone comparison. No catalogue edits or acceptance gate changes.

## Result

| Measurement | Result |
|---|---|
| Target and compiled STT_FUNC extent | 919 bytes each, target `[0x5464420, 0x54647b7)` |
| Raw equality | 875/919 bytes |
| Outside the eleven disjoint RELA fields | 875/875 bytes, 100.00%, `diffs=[]` |
| Relocation operands | 4 PLT32, 3 GOTPCREL, 2 PC32, 2 TPOFF32, all checked |
| Unwind | index 106458, FDE 0xf820b0, CIE 0xca6ed8, 36 operations, no LSDA |
| Direct E8 call | 0x4f04e4c, in the host TSTORE handler |
| Negative controls | 929 rejected in each mode |

The static target is never run. The target file offset is 0x5463420. The verifier
compares the entire FDE through the final backward jump, including the cold
probe loop, global seed initialization and small-table fallback after the return.
The object FDE is located by its PC relocation. Both FDEs have the same encoded
instructions, two trailing NOPs and a zero augmentation length. Both reference
the same CIE bytes with augmentation `zR`. The object check also decodes the
operations with GNU readelf. No relaxation, opcode rewriting or padding mask
is used. The saved hex comes from the rebuilt relocatable object.

## What the instructions establish

* The first comparison checks all 32 bytes of the new value. A zero takes the
  lookup branch at 0x54645c9. A missing account or absent slot exits without
  appending. Removing a present slot records its previous value.
* Otherwise the function obtains an entry from the outer map at self+0xf0.
  The vacant path initializes a 40-byte inner map and inserts a 64-byte
  address/map pair. The thread-local read and write use the same FS displacement.
  The insert at 0x5464642 yields an optional previous word. Absence becomes
  zero. Equality with the new word suppresses the journal append.
* At 0x54646d0 the code checks the length and capacity of the vector at
  self+0x18. A record has stride 0x58 and tag 10. The address occupies bytes
  1 through 20, the key starts at byte 24 and the previous value at byte 56.
  The unaligned intermediate copy also spans padding before the key.

These operations support the REVM `JournalInner::tstore` interpretation.
The harness uses the standard library's hash map. The local entry enum models
the conversion from a table entry into the public entry type. Opaque borrowed
keys keep lookup temporaries live across the out-of-line helpers. A separate
local crate supplies seed generation and instantiates journal growth.
Inlining seed generation in the same crate produced a 903-byte near miss.
Importing it with ThinLTO preserved the second multiplication before the
global-state check and matched the cold spills.

The actual helper implementations, private types, global entropy source and
unobserved journal fields remain unknown. The probe uses DefaultHasher inside
out-of-window helpers, a status-only slow initializer and layout placeholders.
No equivalence is claimed for callees, runtime behavior, the complete node or
other copies. The Rust tests exercise the model only.

## Operand checks

Offsets are relative to the start of the compared body. These targets are
computed from the captured instruction operands and checked separately from
the byte comparison. The role names are inferred.

| Offset | Encoding | Target or resolution |
|---|---|---|
| 0x06c | PLT32 | outer entry 0x4ef7b80 |
| 0x0bc, 0x0cb | TPOFF32 | same TLS symbol at FS−0x578 |
| 0x0df | GOTPCREL | global seed 0x64dfa78 → 0x64ffe90 |
| 0x0f3, 0x0ff | PC32 | 0x64a9958 and 0x64a9948, one constant with addends +12 and −4 |
| 0x1dd | PLT32 | get_mut 0x4ef9140 |
| 0x1f8 | PLT32 | remove 0x4ef8fc0 |
| 0x223 | PLT32 | insert 0x4ef8600 |
| 0x2c0 | GOTPCREL | grow_one 0x64e6cf0 → 0x43bc980 |
| 0x366 | GOTPCREL | init_slow 0x64e22e8 → 0x1770b40 |

The live verifier checks all six callee starts in the unwind index, the
three dynamic GOT resolutions, and the empty-table pointer to 16 bytes of
0xff at 0x450150. The corresponding object constant is checked on rebuild.
A direct-call scan alone cannot exclude indirect references.

## Replay from repository root

Use Linux x86-64, Rust 1.95.0 (59807616e), Python 3.11+ and GNU readelf.
The two local crates forbid unsafe code. They require no registry crates or
custom LLVM arguments. The release profile uses optimization level 3, checked
overflow, one codegen unit and ThinLTO. The verifier saves intermediate objects
and requests v0 symbol names.

```sh
p=research/work-items/RE-011-node115-journal-inner-tstore-5464420
t=tests/test_journal_inner_tstore_5464420_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --manifest-path "$p/harness/Cargo.toml" --offline --locked -j 1
python3 -B "$p/verify.py" --offline --rebuild --controls
HL_TSTORE_OFFLINE=1 python3 -B tools/run_tests.py --only "$t"
# Point HL_NODE_115_BIN at the captured ELF if it is outside artifacts/node/115.
python3 -B "$p/verify.py" --live --rebuild --controls
python3 -B tools/run_tests.py --only "$t"
```

Without `--rebuild`, the verifier reads `body.hex` and the object metadata in
`evidence.json`. Offline replay reconstructs the linked fields in memory using
the pinned operand values, checks the target body digest and recomputes the
comparison. Only live mode authenticates the entire ELF, reads the target
unwind records, scans calls and resolves GOT entries. The 929 controls flip
one bit at each of 919 positions, then test five relocation attributes, a
missing relocation, divergent TLS symbols, truncated CFA, LSDA and bad extent.

## Source references and notices

The control flow was checked against revm-context 41.0.0
(`src/journal/inner.rs`). The local seed model is an altered adaptation of
foldhash 0.2.0 (`src/seed.rs` and `src/lib.rs`). Neither crate is linked.

### revm-context 41.0.0

```text
MIT License

Copyright (c) 2021-2026 draganrakita

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

```

### foldhash 0.2.0

```text
Copyright (c) 2024 Orson Peters

This software is provided 'as-is', without any express or implied warranty. In
no event will the authors be held liable for any damages arising from the use of
this software.

Permission is granted to anyone to use this software for any purpose, including
commercial applications, and to alter it and redistribute it freely, subject to
the following restrictions:

1. The origin of this software must not be misrepresented; you must not claim
    that you wrote the original software. If you use this software in a product,
    an acknowledgment in the product documentation would be appreciated but is
    not required.

2. Altered source versions must be plainly marked as such, and must not be
    misrepresented as being the original software.

3. This notice may not be removed or altered from any source distribution.
```
