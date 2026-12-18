# RE-008 #3928 — How does the protected signer guard combine the two searches?

Staking, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `b0a24774a4`. All ranges use linked ELF virtual addresses,
end exclusive. This packet covers the guard and its current-profile scan.
It builds on the [policy analysis](../RE-008-node115-staking-crate-map/protected-signer/README.md),
[selector](../RE-008-node115-staking-identity-batch-24/README.md) and
[profile lookup](../RE-008-i3928-staking-profile-signer-115/README.md).

## Evidence

ChangeProfile at 0x3c3e959 calls through 0x64e7f00 and tests AL. Inside
the guard, tag 3 takes the lazy set and other tags call through 0x64e5be8.
Membership compares 20 bytes per key. An absent actor returns true.
On a hit, the code constructs both iterators including the state map
at +0x1e8. The first call at 0x3c37a25 writes an optional address.
A present tag returns false immediately. On exhaustion the guard marks
the first iterator finished and checks the second iterator's state
at 0x3c37a40. The second call at 0x3c37a64 inverts its result tag.

The first search loads a key through 0x37c5980, copies its 20 bytes and
calls slot 0x64e4f48 at 0x3d3b0b7. Only tag 0x1a2 selects the payload
at +2. It searches the tree at state +0x180, then compares the owner
against the actor using all 20 bytes. Equal owners continue. A different
owner returns a copy of the owner.
The missing-profile tag 0x95 from 0x3c3f75f goes through cleanup
0x3d57b80. Subtract 0x3d and sign-extend table entry 88 relative to
0x7bca70 to reach 0x3d57d3a, which pops registers and returns. The
search then advances. The verifier checks the dispatch and that arm.

## Implementation and comparison

The independent MIT Rust probe models protected keys, jailed signers
and retired owners. The observed control flow is consistent with two
filtered iterators chained before a single actor exclusion. A standalone
current scan gave 523 bytes against 526. With the chain, capturing the
actor by reference produced 526 bytes but added an indirection at +0x170.
Moving the reference into the predicate matches. Constructing retirement
rows first produced an 811-byte caller. Constructing the current iterator
first reproduces both bodies in one build. These are code generation
observations. Original source syntax and exact types remain unknown.

| FDE | Raw equal | Placed equal | Role |
| --- | ---: | ---: | --- |
| 0x3c377b0..0x3c37ad7 | 765/807 | 807/807 | Guard |
| 0x3d3b020..0x3d3b22e | 507/526 | 526/526 | Current conflict |
| 0x46e7e30..0x46e7e7e | 66/78 | 78/78 | Shared Once vtable shim |
| 0x46dc4d0..0x46dc51e | 66/78 | 78/78 | Shared Once closure |
| 0x37c5980..0x37c5b96 | 518/534 | 534/534 | Protected key iterator step |
| 0x37c3db0..0x37c3fd8 | 536/552 | 552/552 | Retirement iterator step |

Two new staking FDEs, zero raw-equal, two relocation-qualified, 1,333
placed bytes. No masks. Only those two enter bodies.bin in table order.
The two Once functions and two iterator steps already have dependency
windows. Four code generation units preserve both step bodies in this
build. With 16 units the two steps measured 502 and 520 bytes.
The integrated map fold at 0x37c1f00..0x37c20ea is an additional
unmatched candidate. Excluding its two 4-byte fields at +0xd4 and
+0x155, it differs in 19 bytes, including the relative ordering of
the protected pointer load and two ring addresses. census.json retains
the raw candidate and every offset. The separate retirement probe
matches this FDE. No additional window or integrated identity is claimed.

### Placement and unwind

census.json lists all object operands, destinations, raw bytes and frame
records. PC32 and PLT32 use S + A - P. GOTPCREL uses the slot address
in place of S. A is -4 except at guard offsets +0x1f and +0x2f2, where
20 selects the Once state at cell +24. No displacement is taken from
the body being compared.

* The peer selector at 0x46f40b0 supplies the cell, alternate selector,
  vtable, caller Location and Once slot. The target cell's initial
  pointer is 0x46e7ec0, registered under fp-l1-shared. The probe uses
  an opaque initializer. Only the initial data layout and pointer role
  are compared for that binding. The vtable entries at +24 and +32
  bind to the two separately compared functions. Both panic paths use
  the same once.rs path and Location at 0x64936e8. The two Location
  records are checked including the path, length, line and column.
* PLT32 calls bind the two fold symbols by name and FDE. 0x3c35b3a
  and 0x37c04fa provide peer calls to the key iterator and error cleanup.
  0x3c35c53 anchors memcmp, also checked by GLOB_DAT. RELATIVE entries
  bind the signer slot to 0x3c3f5a0 and the guard to its caller.
* Each matched function has a complete STT_FUNC section, one PC32
  frame reference and matching range and CFI after excluding the FDE
  length, CIE pointer, initial PC and trailing NOP padding. Only the two
  iterator steps have LSDAs. Each matches 16 bytes in .gcc_except_table.
  The comparator checks the object personality and LSDA references
  separately, excluding those PC-relative words from CIE/FDE equality.
  It does not prove the runtime personality implementation.
* The two calls from the current search share the exact key-step symbol.
  The retirement scan calls the other specialization. The iterator
  Location records bind to navigate.rs at 534:47 and 161:36 in both
  objects and in the ELF. The path comparisons follow each relocation
  within its own code generation unit, since distinct objects can have
  string sections with identical names.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools 0.33, rustc 1.95.0. No Cargo
dependencies. Run from the repository root. The test executable uses
synthetic fixtures and test-only bindings. The cdylib is never loaded.
Compiler arguments are in census.json. Use --write to regenerate the
two binary comparison artifacts.

```sh
p=research/work-items/RE-008-staking-guard-3c377b0
rustc +1.95.0 --edition=2024 --test "$p/probe.rs" -o work/guard-test
work/guard-test --test-threads=1
python3 -B "$p/census.py"
python3 -B "$p/controls.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c377b0 --stop-address=0x3c37ad7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d3b020 --stop-address=0x3d3b22e artifacts/node/115/hl-node
```

[Offline results](offline.log) cover two independent builds, shifted and
shortened boundaries, one low-bit flip per byte, wrong symbol and
destination per relocation, chain tag, state offset, actor comparison
and capture controls. Model tests exercise chain selection, missing
profile cleanup, actor exclusion, current versus retired keys, tree
and ring storage and addresses differing at the last byte.

## Remaining scope

The full error type, other drop arms, runtime memcmp resolution, callee
integration and staking denominator remain open. Next reconcile the
retired fold's scheduling in this build and replace the opaque
initializer with the proven chain-specific implementation. No gate change.
