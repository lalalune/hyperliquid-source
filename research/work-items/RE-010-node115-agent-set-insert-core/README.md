# RE-010 #3914 · Agent tracker pending-set insertion at 0x3eca790

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The full FDE `[0x3eca790,0x3ecac0b)` is a dependency used by
`l1-shared`. Attribute its bytes to `foundation` / `vendored-crates`
with zero first-party credit.

## Observations

Three direct calls at `0x3be7871`, `0x3be7dc1` and `0x3be8d4d`
reach this function. The middle call is the
[named erase](../RE-010-node115-agent-erase-identity/) insertion.
The other two belong to the [approval paths](../RE-010-node115-agent-approval/).
The function compares a 20-byte key using 16-byte and 4-byte reads,
indexes 56-byte buckets, and copies a 24-byte value. Its cleanup paths
call `0x392ffe0` three times. Eleven distinct panic Locations reference
the vendored IndexMap and hashbrown source trees.

The [report](records.json) compares the complete 1,147-byte
`IndexMapCore::insert_full` object section with the target.
There are 1,037 equal raw bytes. All 1,035 bytes outside the 28
four-byte compiler relocation fields agree. The raw source
[body](body.bin) retains the compiler's zero-filled relocation fields.
The RELA records carry explicit -4 addends. No instruction bytes
are copied into the source from the captured node.

## Reconstruction and controls

The probe uses the repository's vendored IndexMap 2.10.0, hashbrown
0.15.2 and chrono 0.4.38. It represents the pending set as
`BTreeSet<(Address, NaiveDateTime)>` and the key as a 20-byte
address. The key has already been hashed on entry to this function.
Only the map core is compared. The wrappers and their hash choices
keep helper calls out of line and are outside the comparison.

An earlier single-binary erase probe produced a 1,139-byte helper.
It called the grow and rehash helpers directly, eliding the explicit
one-element request. The library plus binary build retains both GOT
calls and the request. A second trial using IndexMap 2.7.1 gave the
same 1,147 machine-code bytes before linking but disagreed at
`core.rs` lines 347 and 530, where the node records 344 and 527.
The selected build agrees on all eleven path suffixes, lines and
columns. The version is a reproducible candidate, not a unique
identification of the original dependency tree.

Run from the repository root with Rust 1.95.0 installed.

```
python3 -B research/work-items/RE-010-node115-agent-set-insert-core/verify.py
```

The verifier runs two fresh locked offline ThinLTO builds with
`-C save-temps`. Neither ELF is executed. It extracts a whole
`STT_FUNC` and its relocation section, checks the linked probe FDE
and target FDE, and decodes every PC-relative operand independently.
All six direct calls, eleven GOT references and eleven data
references must agree with their recorded roles. Each probe call
must select the complete mangled object symbol or the exact
`_Unwind_Resume` PLT import. The captured ELF's GOT slots,
callee extents and unwind import are pinned independently.
The pre-link bytes, full relocation records and comparison must
reproduce. The two live links must also agree within that checkout.
`--write` regenerates the compiler section and report after those checks.

The verifier flips each of 1,035 unmasked bytes, removes each mask in
turn and perturbs each displacement in the target and both live
links. Each corruption must fail the corresponding check.
[offline.log](offline.log) retains results at the working root and
a second source root with a different absolute path.

## Limits

Target helper names are inferred from their call boundaries.
The target and probe lengths differ for grow (100 versus 38 bytes),
rehash (1,953 versus 1,155) and tree drop (849 versus 773).
No helper, caller, runtime behavior or whole-node equivalence
is credited. The matching layout does not uniquely identify the
original Rust types. The prior partial erase evidence is unchanged.
