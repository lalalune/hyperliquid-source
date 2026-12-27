# RE-009 · #3923 · Catch-up end-of-block selector

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

**Unmatched.** The [registered selector](nth_back.bin) and the complete
node function both span 8,099 bytes. Only 764 bytes agree at equal
offsets and 7,335 differ. The first difference is at +0x11. This is a
raw comparison of the entire ET_REL function against the node FDE.
No masks, trimming, padding or gate changes. Equal lengths alone say
little about identity.

## Deriving the iterator runs

The registered build uses one call to `self.0.iter().nth_back(49)` per
history instead of expanding 50 Rust steps by hand. The iterator's
next_back implementation has no forced inlining annotation. Insert uses
an inline hint and entry retains its always-inline annotation. The
compiler experiments on map drops, thread release and separate assignments
below supply the remaining settings. No inline step counts are supplied
to this version of record.

| Complete body | Bytes | Instructions | Calls | Raw tree / helper | Linked tree / helper |
| --- | ---: | ---: | ---: | ---: | ---: |
| Node | 8,099 | 1,688 | 170 | 5 / 45 | 4 / 46 |
| nth_back(49) | 8,099 | 1,699 | 170 | 5 / 45 | 4 / 46 |
| nth_back(48) | 8,066 | 1,691 | 168 | 5 / 44 | 4 / 45 |

Each of the 91 helper calls in the registered build has a near missing-item
branch with one exit per map. The two actual DoubleEndedIterator methods
match the 74-byte node helpers after binding each tree branch. The
[record](natural.json) retains the compiler relocations and all helper
bytes. It also records four addresses of the rsp+1 payload slot and two
32-byte old-value copies shared by the occupied ring and tree paths.
These copies were absent in the earlier always-inline insert build.

The full call-site classification and six replacement checks below
belong to separate experiments. The registered build still differs
in register allocation, unwind paths and instruction order. The 170/170
classification result does not transfer to this build.

## Explicit-step controls

The following measurements use the original expanded Rust model.
Its ordinary selector is 63 bytes shorter than the node. No second
window is counted for any control.

## Observations

Addresses are ELF virtual addresses. The call at 0x2d24ed9 reaches
0x2d25620. FDE 0x119bd3c covers [0x2d25620, 0x2d275c3). The
[catch-up transition](../RE-009-node115-abci-catchup-transition/README.md)
establishes the selector behavior. The [history retention packet](../RE-009-node115-abci-history-retention/README.md)
identifies the two maps and the split between inline and separate steps.
These counts are inputs to the model, not an independent discovery.

| Complete function | Bytes | Decoded instructions | Calls | Separate L1Map inserts |
| --- | ---: | ---: | ---: | ---: |
| Outlined map control | 5,168 | 1,151 | 150 | 2 |
| Bare payload control | 7,982 | 1,673 | 162 | 0 |
| Optional payload probe | 8,036 | 1,683 | 170 | 0 |
| Node #115 | 8,099 | 1,688 | 170 | 0 |

The comparison follows direct calls to the raw operation, both retention
paths, checkpoint save, linked digest and visor publication. Each path
takes 50 reverse steps. For the first five raw and four linked steps the
model selects the ring or calls the tree boundary. Each remaining step
calls a separate iterator helper. The target and compiler pass rsp in
rdi, test the returned rax and branch on zero to one common exit per
history. An absent item skips that history's split.

| Path | Target helper | First and last target call | Missing exit | Probe offsets | Calls |
| --- | --- | --- | --- | --- | ---: |
| Raw, engine +0x400 | 0x2666c80 | 0x2d25ec8 to 0x2d261b4 | 0x2d262ac | +0x8c4 to +0xba0 | 45 |
| Linked, engine +0x3e0 | 0x2666cd0 | 0x2d26bfd to 0x2d26efa | 0x2d2701c | +0x154e to +0x183b | 46 |

Each compiler helper matches 70 of 74 bytes before resolving its one
conditional branch. The five raw calls and their helper branch refer
directly to one BTreeMap iterator specialization. The four linked
calls and their helper branch refer directly to a second one. The
verifier rejects crossed symbols before placing either branch at
the shared node destination 0x239a3d0. Both placed helpers match
all 74 bytes. This checks the edges only. The tree implementations
in this build span 709 bytes each versus 693 in the node. These helpers
already have evidence. They are not registered again.

## Cleanup comparison

The previous driver retained the drop entry for Payload. Retaining
the entry for Option<Payload> instead leaves the source of the
selector unchanged. The compiler now emits five payload cleanup
and unwind-resume pairs instead of one. This adds eight call sites,
ten instructions and 54 bytes. The bare payload version remains a
compiler control. The total call count now agrees, but register
assignment, branch distances and other call boundaries still differ.

| Node drop VA | Node resume VA | Probe drop offset | Probe resume offset |
| --- | --- | --- | --- |
| 0x2d273d2 | 0x2d273da | 0x1d4c | 0x1d54 |
| 0x2d2748d | 0x2d27495 | 0x1e2e | 0x1e36 |
| 0x2d274fe | 0x2d27506 | 0x1e9f | 0x1ea7 |
| 0x2d2752b | 0x2d27533 | 0x1ecc | 0x1ed4 |
| 0x2d2757a | 0x2d27582 | 0x1f1b | 0x1f23 |

The node calls 0x2e02160 with rsp+0x130. The probe uses rsp+0x138.
Each then moves the exception from r12 to rdi before calling
_Unwind_Resume. The table pairs calls in address order. It does
not assert identical landing-pad coverage.

The cleanup helper at 0x2e02160 is a separate rust-core window.
The new compiler output matches the [original object](../RE-009-node115-abci-execution-edges/bodies.bin)
at offset 1096, including both unplaced allocator references.
[Wave 3](../RE-009-i3923-abci-relocations-wave3/comparison.json)
record 130 already placed the call at field +28. The same symbol and
addend occur in the tail jump at field +53. The verifier derives
the slot from the earlier call, checks 0x64df4a0 resolves to
0x635de30 and recomputes both displacements. The [placed helper](drop.bin)
matches 59/59 bytes, up from 55/59. Its previous registration is
preserved under prior_candidate. No helper bytes count toward
the selector.

## Replacement on unwind

A failed drop can leave a new descriptor installed. The [prior history
analysis](../RE-009-i3923-pair23-B-history-unwind/README.md) established
the node paths. Here the verifier runs that analysis again and compares
the Rust selector's own call sites and stores against its result.
The offsets below are relative to the start of the unlinked selector.
Each cleanup comes from the action-zero call-site row covering the
last byte of the old owner's call. The rebuild reads that table from
the same object section's frame and checks the selector bytes and size.

| History | Operation | Producer | Old owner call | Cleanup | Node cleanup |
| --- | --- | --- | --- | --- | --- |
| Raw | Collect | 0x209 | 0x296 | 0x1e74 | 0x2d274d3 |
| Raw | Promote | 0x366 | 0x4f6 | 0x1dff | 0x2d2745f |
| Raw | Split | 0xbc4 | 0xbce | 0x1d25 | 0x2d273b2 |
| Linked | Collect | 0xf3f | 0xfc6 | 0x1e3b | 0x2d2749a |
| Linked | Promote | 0x1082 | 0x11e6 | 0x1d9a | 0x2d273fa |
| Linked | Split | 0x1860 | 0x1868 | 0x1cf3 | 0x2d27387 |

Label successive producer outputs A through D. On both normal return
and cleanup the four words installed at engine +0x400 or +0x3e0 are
[A, B, 0, C] for collection, [1 << 63, A, B, C] for promotion and
[A, B, C, D] for splitting. The checker tracks register and fixed stack
origins through the normal graph, discards drain scratch at the old
owner call and follows both continuations through the fourth store.
Controls swap cleanup entries between histories, set nonzero actions
and remove the final store from each of the twelve paths.

The node's split path drops the inner tree at map +8. The compiler
calls the whole map destructor at map +0. The descriptor result assumes
the indicated producers and normal drain-loop exit. It does not prove
equal destructor behavior, equal reachability or an identical unwind table.

## Inlining the two map destructors

The ordinary build calls a whole-map destructor at both split sites.
A fifth control recovers the two Rust symbol names from those call
relocations, then passes LLVM `-force-attribute=<symbol>:alwaysinline`
for just those two definitions. This is a deliberate compiler experiment.
No bytes or branches are edited in the selector. It does not establish
the node's build flags.

| Build | Bytes | Instructions | Calls | Near exits | Short exits |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ordinary | 8,036 | 1,683 | 170 | 81 | 10 |
| Inline map drop | 8,202 | 1,706 | 172 | 91 | 0 |
| Node | 8,099 | 1,688 | 170 | 91 | 0 |

Both split paths now call the tree destructor with the map address
plus eight. The raw call at +0xc96 has cleanup +0x1dcb and the linked
call at +0x1a28 has cleanup +0x1d99. The verifier reruns all six
replacement comparisons. It checks that the only relocation in each
139-byte destructor names the same dying_next specialization as both
earlier drain loops for that history. Resolving its call field at +119
to 0x2444fa0 reproduces all 139 bytes at 0x24738f0 in both cases.
That function is already registered under rust-alloc.

Inlining also moves the two missing-item exits to +0xcb7 and +0x1a46.
Even the final checks at the ends of the two runs now require long
branches. The experiment accounts for the branch widths, but it adds
103 bytes relative to the node. This control remains unregistered.
The additional build is checked by --rebuild.

## Comparing cleanup classifications for every call

Two further controls address the two extra calls in the inline map
drop build. On unwind from releasing the thread handle, that build
has a second release of the thread packet and a panic-in-cleanup call.
The node instead groups the thread release through GOT 0x64dfe58
with detach and the normal packet release. The slot resolves to
0x5c98b40.

Before changing any thread attributes, the inline control requests
LLVM's pre-InstCombine dump for the actual std thread release symbol
from the ordinary object. The rebuild requires nounwind on the std
definition. Both following builds explicitly propagate that attribute
with -force-attribute, keep the map-drop overrides and use
-split-spill-mode=size. These are experimental compiler settings.
The source change between them gives the ring and tree paths separate
Rust assignments of the same split result. Both still use assignment
so the replacement runs on unwind.

[sites.py](sites.py) classifies every node call by direct target or
RIP-relative slot and every compiler call by its relocation symbol.
The table groups related specializations, including both history maps.
It pairs the nth occurrence of each role in increasing instruction order.
It then looks up the final byte of each call in the exception table.
Each pair compares the following properties.

- Absence of a covering row versus a row with no landing pad.
- For a nonzero pad, its one-based rank among distinct nonzero pad
  addresses in the function, sorted in address order.
- The action value for each covered call.

Both controls and the node have 170 calls and 27 call-site rows.
The shared assignment agrees on 168 classifications. Only the second
and fifth _rjem_sdallocx occurrences differ. Separate assignments put
the two tree drops before the respective ring releases in address order
and reproduce all 170 classifications. The [controls](controls.json)
include digests over all paired offsets and classifications.

The separate-assignment body has 8,121 bytes and 1,697 instructions
against 8,099 and 1,688. The 22-byte size difference does not count
the unequal bytes. One missing-item branch per map goes through extra
register reloads. The ordinary single-exit check remains unchanged.
The experiment tests call families and table layout only. Reordered
calls to the same symbol can pair differently and equal pad ranks
do not establish equal cleanup code. No identity or gate change follows.

## Which maintenance thread does the selector call?

The node's direct call at 0x2d2726c reaches 0x2d46820. A compiler
output can contain several specializations of the same std routine.
Searching for the right bytes anywhere in that output misses which
specialization the selector calls.

[thread_probe.py](thread_probe.py) compiles the selector with the
[maintenance probe](../RE-009-node115-abci-maintenance-thread/README.md).
Both builds use its shared handle type, closure factory and supporting
users of Option<String> and io::Error. They retain the two map-drop
inlining requests and the observed std thread release attribute. They
leave global inline and import limits at their defaults, requesting
noinline only for the two tree iterators. The original maintenance
engine compiles as an rlib with two codegen units.

| Build | Selector bytes | Call offset | Called helper bytes | Reference also present |
| --- | ---: | ---: | ---: | --- |
| Spawn in selector crate | 8,195 | 0x1cb6 | 1,797 | Yes |
| Inline launcher from maintenance crate | 8,085 | 0x1c71 | 1,894 | Yes |

In the second build a small function in the engine crate takes the
owned handle and flag, spawns the same task and returns the JoinHandle.
LLVM receives an alwaysinline request for that function when building
the engine rlib. The selector still drops the JoinHandle. This changes
where Rust specializes the spawn routine.

The rebuild resolves the selector's E8 relocation by symbol and checks
the definition in the same build. Only the launcher selects the exact
1,894-byte **unlinked** body from the maintenance packet. All 43
relocation offsets, kinds and addends match that earlier object.
The prior packet covers its comparison to the node. This experiment
does not bind every outgoing relocation again, register a duplicate
helper or transfer the result to the registered selector.

## Implementation and limits

[build.py](build.py) stages the [compact selector](../RE-009-node115-abci-end-root/probe/end_root.rs),
[history](../RE-009-node115-abci-end-block-history/probe/hist.rs) and
repository L1Map in scratch. It retains the layout assertions, including
the output payload size 0x80, state pointer at +0x450 and two map offsets.
It specializes the 50th-item search into explicit Rust steps and requests
inlining for record, insert, entry and the first reverse steps. The
tree arm uses rows.next_back() directly. LLVM's inlining threshold
keeps the tree iterator out of the selector without a Rust wrapper.
The outlined control leaves the map insert and entry at their original settings.
Two further controls select 49 items or swap the inline counts. Both
fail the expected call-order check.

[selector.bin](selector.bin) is the complete unplaced selector body.
[objects.json](objects.json) retains its relocation list and the helper
bodies, fields and selector call-site table. Only numeric ThinLTO suffixes on anonymous constants
are removed from labels. No instruction bytes are changed. The
[comparison](records.json) uses target VAs and compiler section offsets.
[controls.json](controls.json) records the alternate builds and adjacent rank.

The selector has 91 six-byte conditional exits at the iterator calls.
The probe has 81 six-byte and ten two-byte exits. The 40-byte difference
in branch encoding does not explain the whole gap. The layout, complete call bindings and unwind data remain unresolved. The external callees
are boundaries. No runtime equivalence, complete call closure or
whole-selector identity is claimed.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33, with a writable work directory:

```sh
p=research/work-items/RE-009-i3923-catchup-selector-115
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B tools/run_tests.py tests --only tests/test_abci_catchup_selector_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Direct rustc builds use edition 2024, optimization level 3, overflow
checks, 16 codegen units, ThinLTO, PIE, an import limit of 60
and an inlining threshold of 200.
No Cargo resolution or network access is needed. The rebuild compares
two clean compiler outputs, then checks the alternate builds and adjacent rank. Neither
the captured ELF nor any compiler output is executed.
