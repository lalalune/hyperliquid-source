# RE-006 #3915. Control flow in a DEX-triggered book sweep and three spot submissions

The component is `orderbook`. The sole target is Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The offline source base is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The additional input is the MIT reconstruction in the sibling packet
`RE-006-i3915-callers`. The verifier pins nine files there and the build
checks its record projection from `RE-006-i3915-book-event-release`.
All ranges below are half-open link-time virtual addresses.

This work accounts for branch paths and cleanup destinations that were
unresolved in the previous comparisons. It leaves **all four byte mismatches
open**. No windows or progress gate are requested.

## DEX sweep at 0x23fd480–0x23fdb51

The driver at 0x2bf9660 calls this function at 0x2bf97fb, before its call at
0x2bf9831 to 0x2419810. The independent Rust implementation iterates ordered
user maps, gathers status-10 orders, extends them with live slab rows, invokes
removal with reason 2 for each snapshot entry and appends a journal marker.
The loop at 0x23fda3f calls 0x23ce3e0. The semantics of that callee and the
higher-level reason code remain separate questions.

Two clean builds of `sweep.rs` with `--cfg inline_tree` reproduce the previous
1,745-byte unplaced section. It still has 771 raw byte differences and 712
differences after ordinary placement of the 16 compiler RELAs. The first
collector operand occurs at compiler offset 0x441 and node offset 0x431.
The verifier checks these as independent call sites. Their resolved
destination is 0x233c470. It repeats the caller, helper, panic location,
complete decode and operand checks against the prior raw comparison. There
is no additional byte mask, shift or padding correction to the code.

The new comparison follows both bodies from entry and from every nonzero
landing pad. It checks both successors of each conditional branch, follows
direct jumps and skips NOPs. It fails on an internal jump to a non-instruction,
a jump-only cycle, a mismatched operation or any unreachable instruction
other than a NOP. The rows in `paths.json` use offsets from the function start.
The correspondence is over pairs of instruction locations. A compiler
location can match more than one node location when paths share a suffix.

| Body | Decoded instructions | Visited | Unvisited NOPs | Visited bytes |
|---|---:|---:|---:|---:|
| Rust | 397 | 389 | 8 | 1,658 |
| Node | 398 | 390 | 8 | 1,660 |

Three differences explain the local tree traversal comparison.

* The unsigned branches at compiler offsets 0x1c9 and 0x1d9 correspond to
  node offsets 0x1c9 and 0x469. Each switches between `jb` and `jae` with
  the taken and fallthrough successors exchanged.
* The node performs `xor eax,eax` and then `mov r13,rbp` at 0x212 and 0x214.
  The corresponding compiler path executes the move at 0x1cd, jumps to
  0x21e and clears EAX. These instructions use disjoint registers. The move
  preserves flags. Both orders end with RAX zero, R13 equal to RBP and the
  flags from the zeroing XOR.
* The compiler calls the collector at +0x440 and the node at +0x430.
  The linked CIE and FDE match with their personality and PC-relative
  references resolved and the four bytes of final compiler FDE alignment
  excluded. In the 72-byte LSDA only byte 5 differs. The first protected
  range is [0x438,0x445) in Rust and [0x428,0x435) in the node. Both land
  at 0x6a2 with action 0. The other nine rows agree. All 13 calls have the
  same corresponding cleanup disposition, including calls with no entry.

The instruction comparison retains identical encodings outside these cases,
direct control transfers and padding. It checks an unchanged call at the
same location or the one verified PC-relative collector displacement.
This is a local static correspondence. It assumes the call boundaries behave
as projected and does not model transient return PCs, asynchronous interrupts,
allocation failure execution or callee internals.

## Shared spot adapters

The previous packet follows the fee and `hyperliquidity_ensure_orders`
callers into three adapters. Each clones a consumed 224-byte order into the
book call, tests the result niche, transfers an 88-byte successful placement
or releases owned error storage, then drops the original. The rebuilt Rust
and node functions have unequal complete extents. The comparison preserves
the original raw sections, successful move checks, direct references and
ordered calls via the pinned `spot.json` and fresh builds of `spot.rs`.

| Node range | Engine | Rust / node bytes | Entry paths | Cleanup paths |
|---|---|---:|---:|---:|
| 0x5187640–0x5187ab8 | 0x590da50 | 1,147 / 1,144 | 370 | 3 |
| 0x5187ac0–0x5187f38 | 0x5905cf0 | 1,147 / 1,144 | 370 | 3 |
| 0x2d1ea60–0x2d1ee55 | 0x23f0a80 | 1,027 / 1,013 | 75 | 3 |

The additional check enumerates paths through each decoded body from entry
and the two cleanup entries. Each path retains the conditional mnemonic and
direction, ordered call indices, and return or non-returning terminator.
The two non-returning roles are the allocation error handler and
`_Unwind_Resume`. Each body has just a jump and a trap outside this walk.
The verifier compares the sorted paths with multiplicity and keeps their
digests, inspected call-site tables, pad offsets, call addresses and handler
roles in `paths.json`. All 824 projected paths and 45 call dispositions
agree. These are syntactic paths, including infeasible combinations. The
projection does not establish equal branch inputs, register values, stack
locations or observable behavior on every path.

For 0x2d1ea60 the last optional buffer at order+0x58 needs a specific
predicate comparison. The node tests the absent niche 2^63 and then zero.
The compiler uses signed `jle` after testing the capacity. For a valid
`Option<Vec<_>>` the capacity is either the niche or in [0,2^63). In that
domain these conditions skip exactly the same frees. The verifier checks
the observed instructions and destinations before representing that decision
as one branch. Other negative bit patterns are outside the domain and would
produce different decisions. The 32-byte element scale, release pointer at
+0x60 and sentinel are checked. This comparison does not assume the memory
is valid for arbitrary corrupt inputs.

## Controls and reproduction

The sweep controls flip the low bit of each byte in both placed code bodies
and both LSDAs, independently of the input hashes. Of 3,634 trials, 3,419
are rejected by the path checks. The remaining 215 are confined to original
NOP bytes. Their offsets are retained. All LSDA flips, 32 independent operand
corruptions, eight targeted instruction substitutions, a truncation and an
LSDA swap are rejected. The spot checks repeat 38 controls per root, then
reject 105 more condition inversions and landing-pad changes across both sides.
Seven sweep tests and four spot tests run on synthetic data with host callbacks.

From the repository root on Linux x86-64 with the pinned inputs available,
run the following offline commands.

```sh
P=research/work-items/RE-006-i3915-callmore
python3 -B "$P"/proof.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates only `paths.json`. The offline log records tool versions.
The existing builders use rustc 1.95.0, edition 2021, opt-level 3, PIC and
overflow checks. The sweep uses 256 codegen units and resolved rust-src
prefixes. The spot static libraries use ThinLTO, saved objects and 32 or 1
codegen units. The script reads actual .eh_frame bounds, checks node and
source digests, builds twice in separate temporary directories, and runs
host tests only. No captured executable is run. The earlier `inline.json`
and `spot.json` retain raw compiler bytes and relocations, pinned here by
hash. The next comparison should address the 16-byte stack frame difference
in both larger spot adapters and the placement of the tree branch in the
sweep. No transitive helper or whole-ELF identity follows.
