# RE-002 #11390 · Context container drop at 0x563a360

Foundation, dependency `rust-core`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Static comparison with
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

The complete `0x563a360..0x563a526` FDE matches Rust 1.95.0
`core::ptr::drop_in_place::<Container>`. The unlinked object matches
388 of 454 raw bytes and all 370 bytes outside 21 RELA fields. Binding
the ten symbols at observed addresses gives 454 of 454 identical bytes.
The CIE, CFA, personality, LSDA and all nine call-site entries agree.
Only that function receives credit.

## Layout and code generation

The [earlier layout study](../RE-012-node115-node-runtime-revm-evm-drop-layout/README.md)
localized a revm context and reported 449 bytes. The
[container probe](../RE-007-node115-container-drops/README.md) called
the two reference-count slow paths directly. The
[journal probe](../RE-002-node115-revm-journal-drop/README.md)
also reported the merged capacity check. This model isolates both issues
using the standard library and no registry dependencies.

* The parent beginning at `0x547e630` calls this destructor at
  `0x547f524` and `0x547f9c7`. [main.rs](main.rs) checks the
  offsets of the transaction at +0xe0, shared parameters at +0x250,
  journal at +0x270, local message at +0x3a0, local handle at +0x3b8,
  context error at +0x3c0, 2560-byte boxed table at +0x3e0 and vector
  of 512-byte frames at +0x410.
* The decrement for the shared reference uses a lock prefix. The one
  for the local reference does not. An independent [model.rs](model.rs)
  rlib instantiates Arc of 256 u64s and Rc of RefCell of a byte vector.
  This boundary preserves the GOT calls. A second build of that crate
  with [alloc.rs](alloc.rs) checks the two slow paths independently.
* The optional local string buffer uses a signed capacity, pointer and
  length. The absent state uses isize::MIN. Present values own the raw
  parts of a Vec of bytes. Restoring that vector for a present value
  leaves distinct absence and zero-capacity tests in both normal and
  cleanup paths. UnsafeCell on the handle affects field layout. The
  context error remains a standard Option of String. The outer container
  and inner context have separate cleanup scopes.

These stand-ins reproduce the destructor and constrain the offsets.
The original types, field names, precise dependency versions and
optimizer settings remain open.

## Observed placement

[verify.py](verify.py) validates object relocation offsets, kinds, original
zeros, symbol identities and addends. The external addresses come from
registered destination windows and ELF relocation tables. Each symbol
binds to one address. For every field it computes destination minus 4
minus field address, using the GOT slot for GOTPCREL. The PLT entry
at 0x63f0a50 jumps through 0x64ee178 with an _Unwind_Resume JUMP_SLOT.
The other four slots have R_X86_64_RELATIVE entries.

| Offsets | Destination | Resolved function |
| --- | --- | --- |
| 16 | 0x5632360 | Tx drop |
| 42, 344 | 0x64e6cd8 | Arc slow path 0x5be3ec0 |
| 54, 356 | 0x5626800 | Journal drop |
| 89 | 0x64e4fb0 | Rc slow path 0x5be8f70 |
| 121, 153, 173, 220, 261, 302, 395, 415 | 0x64df4a0 | sdallocx 0x635de30 |
| 188 | 0x5b4f5f0 | Vec drop |
| 310, 438 | 0x63f0a50 | Unwind resume PLT |
| 368 | 0x5637990 | Local drop |
| 430 | 0x56445b0 | Stack drop |
| 444, 450 | 0x64df4c0 | panic_in_cleanup 0x1680cab |

[bodies.bin](bodies.bin) retains the unlinked object and
[placed.bin](placed.bin) the result. [records.json](records.json)
preserves the hashes and unwind data. This placement uses known
addresses. A complete linked image remains open.

The Arc (30 bytes), Rc (56), Local (109) and Stack (90) probes also
agree outside relocation fields and on unwind data. The Tx, Journal
and Vec probes have lengths 219, 150 and 238 versus 329, 744 and 167
on node. Their roles and call boundaries suffice for this caller.
Transitive identity and runtime behavior remain unverified. All helpers
are excluded. A useful next check is the frame element's drop order
inside the vector helper.

## Attribution

The [unwind join](../RE-002-i11364-unwind-join/README.md) lists
`component:assets` in its historical snapshot. The underlying
[ownership table](../RE-001-node115-function-owners/README.md) marks
this as a lead from its single direct caller. That caller also has
a caller-derived lead. The node-runtime part list was an investigation
assignment. The measured compiler item is core drop glue. This follows
the #11390 correction in the container probe and the foundation/rust-core
registration for Local at 0x5637990. There is no first-party credit.

## Reproduction

Use Rust 1.95.0 with the x86_64-unknown-linux-gnu standard library and
Python with repository dependencies. From repository root run

```sh
p=research/work-items/RE-002-node115-context-container-drop
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_context_container_drop_115.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[offline.log](offline.log) records two clean sequential builds at
opt-level 3 with overflow checks, one codegen unit for the dependency,
16 and ThinLTO for the main crate. The compiler emits objects only
with /usr/bin/true as linker. No probe or node executable runs.
A normal Option of String with a plain Rc produces 449 bytes. Removing
one word from the boxed table preserves the length and fails comparison.
A shortened unwind range, one changed bit in each fixed byte separately
and all 21 changed displacements are also rejected.
