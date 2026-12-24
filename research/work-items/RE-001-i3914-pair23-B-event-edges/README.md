# RE-001 #3914 B · Event context callers and the Uint cleanup path

Component `l1-shared` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The source and ownership snapshot is
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The inputs pinned in
[records.json](records.json) were unchanged at the final replay on
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. Only offline parsing and
compilation of existing authored Rust were used. No captured code ran.

## Later result

The event body `0x421dc00` has since been matched in full (1,393 B, 1,349/1,349
outside relocation fields) by [RE-001-l1-tx-hash-421dc00](../RE-001-l1-tx-hash-421dc00/README.md)
and is registered under `l1-shared`. The Uint adapter is registered by
[RE-002-i11389-p18-u64x3-abi-encode](../RE-002-i11389-p18-u64x3-abi-encode/README.md).
The "Negative event result" below describes an earlier candidate that was not
kept, and the ownership remarks and gap counts describe the dated snapshots.
The call-site count here (120 zero, six loaded from `+0x58`) corrects the 118 in
the first of those packets.

## Findings

The [earlier event study](../RE-005-node115-event-context-id/README.md) covered
three callers and reported a tentative count of 126 calls. The
[Uint probe](../RE-001-i3914-l1-shared-rebuild-uint-triple/README.md) compared
the adapter and left both cleanup callees and its exception records open.
This packet checks the direct callers, the two nested cleanup bodies generated
by the same typed adapter, their data and unwind records, and the specific
uncompared address sets from #3914. The enclosing event body still differs.

### Event arguments and branch selection

[The 126 direct sites](event-sites.tsv) lie in 105 FDEs. All have a nearby
32-bit comparison with 1 and a conditional branch around the call. The two
words come from offsets `+0x28` (rdx) and `+8` (rcx). At `0x2c3854c` an
alias keeps the base in rax while rcx is overwritten. The mode byte comes
from the same state at `+0xb9a` in 82 sites and `+0x170a` in 41. Three other sites
use a separate base. Calls `0x51fbe8e` and `0x51fc7c8` read the mode at
outer `+0x34`, and `0x51fc656` uses outer `+0x48`. The state pointer comes
from outer `+0`, `+0x10` and `+0x10`, respectively. `0x51fc7c8` also has an
earlier skip when the byte at outer `+0x35` is nonzero.

120 sites clear r8d. Each of the six remaining sites has a zero-passing
counterpart in the same order placement routine. [selectors.json](selectors.json)
contains the register saves, reloads, engine return check, selector bytes and
both call VAs. On the observed post-engine branch, let x be the word used in
the selector and H be `2^63`. The instruction sequence computes
`(x + H + 1) & (signed(x) >> 63)` in wrapping 64-bit arithmetic. A zero result
branches to the state check preceding the `+0x58` load, 1 reaches the state
check preceding the zero argument, and other values bypass both sites.
The save/reload chain is consistent with the fifth argument of the placement
routine supplying the pointer for the `+0x58` load.

[The 18 upstream direct calls](placement-sites.tsv) include local copies into
the high half of the final 16-byte chunk of that argument. In particular the
six perpetual wrappers copy the word at `r15+0xa0` to `rsp+0x88` and pass
`r8 = rsp+0x30`. At `0x2c235b7` the table records the linear copy from
`rsp+0x328`. An alternate predecessor loads that word at `0x2c233ca`,
stores it at `0x2c23449`, and jumps over the linear copy at `0x2c234c6`.
This analysis identifies local data flow. It leaves the semantic name,
reachability of nonzero inputs and other predecessor paths unresolved.

The verifier scans every possible rel32 call and jump in `.text` to the eight
selected targets. It decodes each candidate caller from its actual FDE start
through its end, checks each hit on an instruction boundary and finds no
relocated R_X86_64_RELATIVE pointer to these eight starts. Indirect calls,
other sections and full control-flow reachability remain outside this scan.
There is exactly one direct caller of `0x44e6af0`, at `0x421dd15` inside
`0x421dc00`. The owner snapshot labels the adapter a bridge lead solely from an
inventory. This direct call supports placing the adapter with the shared event
path. The event builder itself is missing from the older
[denominator table](../RE-001-i3914-l1-shared-denominator/inventory.tsv).
It has an unknown owner in the owner snapshot and a prior-packet verdict
in [residual ownership](../RE-001-i3914-l1-shared-residual-ownership/verdicts.tsv).
These are reasons to review ownership before counting either body.

### Compiler and non-code comparison

Two fresh compilations of the existing MIT candidate and driver produced the
same relocatable object, SHA-256
`e657777088f7eba548418f62d3007591156889f007e577fabc6142dd3f08a802`.
[compiler.json](compiler.json) retains the unplaced sections, relocation
symbols and addends. The target checks cover the three full FDEs below.

| Body | Bytes equal before placement | Non-relocation bytes equal | Placed text | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| Uint adapter `0x44e6af0` | 280/324 | 280/280 | 324/324 | 72 | 48 |
| Token drop `0x3d8fae0` | 373/401 | 373/373 | 401/401 | 104 | 52 |
| Vector drop `0x44e3500` | 169/192 | 168/168 | 192/192 | 104 | 28 |

Zero of three unplaced bodies are raw equal. All 821 bytes outside the 24
four-byte relocation fields agree. [adapter.py](adapter.py) uses the observed
reference layout for PC32, PLT32 and GOTPCREL operands. It checks the complete
917 bytes after placement with no additional masks. Symbol resolution strips
the local Rust disambiguator suffix for lookup only. These placements use
known target addresses. They do not predict a standalone link. The preexisting
[Token drop](../RE-010-node115-action-struct-hash/README.md) and
[vector drop](../RE-002-node115-wave20-drop-loop-link/README.md)
comparisons must not be counted again.

The recursive destructor bounds the tag at 8, then dispatches through
`0x7bdfb4`. The nine compiler PC32 table entries reproduce all 36 bytes.
Tags 0, 3, 4 and 5 jump to `0x3d8fbd2`. Tags 1, 2 and 6 use `0x3d8fb08`.
Tags 7 and 8 use `0x3d8fb1e` and `0x3d8fb47`. The typed Uint tag 4 takes
the first of these exits. The common 32-byte CIE and three FDEs compare
in full after resolving the personality PC-relative slot, FDE-to-CIE distance,
function start and LSDA pointer. The three complete compiler exception sections
match as raw bytes. The native encoder `0x169e350` still has a broader contract
than the candidate's Uint-only encoder. Allocator, import and personality
implementations and action-record semantics remain unproved.

### Negative event result

[All 11 outgoing calls](records.json) of the 1,393-byte event body were
resolved to direct destinations or dynamic relocations. Only the calls
through `0x64e0148` and `0x64e0150` have a cleanup landing pad.
[The separate A candidate](event-negative.json) has 1,435 bytes. Its FDE
differs at offsets 12 and 56 after excluding address fields. Both the length
and the CFI advance increase by 42. The first four LSDA ranges retain their
starts and lengths, while the two pads move from `+0x551` to `+0x57b` and
the last range grows from 896 to 938 bytes. This is an extent mismatch.

## Historical coverage

[The gap list](gaps.tsv) records body hashes, historical sets, owner grades,
registration and all direct edges from the 229 inventory FDEs. The two issue
counts are from different revisions. The original mapped inventory at
`d8fa16863642aacf21b7ac3654e6eab66490bf99` left 179 outbound destinations
unregistered. The later review at `b7afab26968638c5f50e58fd5f8796fe725a398a`
had 154 of those outstanding and 83 unregistered inventory bodies.
[snapshots.tsv](snapshots.tsv) freezes those memberships and the later
registration at `7f21f18d`. The graph uses 1,506 direct calls to FDE starts,
with 573 distinct external destinations. Registry checks require the complete
target extent and body hash.

| Historical set | First-party registrations | Dependency registrations | Unregistered |
| --- | ---: | ---: | ---: |
| 83 inventory | 45 | 4 | 34 (157,755 B) |
| 179 outbound | 32 | 100 | 47 (300,249 B) |

Of the 81 unregistered bodies, 16 have a proved owner in the owner table,
58 are leads and seven have unknown owners. These are mixed component sets.
The three registered tracker adds are `0x368acd0`, `0x368b9d0`, `0x368e2e0`.
The five others at `0x368c5b0`, `0x368d380`, `0x5378220`, `0x537aa60`
and `0x537b870` total 24,941 bytes. `0x5373ab0` has a first-party window
and `0x57fa7e0` an alloc dependency window. A registration alone does not
validate a source type, ownership, helper equivalence or the entire component.

## Reproduce

Run from repository root. Python 3.12.14, Capstone 5.0.7, pyelftools 0.33,
Bash, rustc 1.95.0 with x86_64-unknown-linux-gnu installed were used on
Apple arm64. [rebuild.sh](rebuild.sh) uses ThinLTO, opt-level 3, overflow
checks and a single codegen unit for the static library. The existing probe
provides its Cargo.lock and pinned sources. This direct rustc build needs
no Cargo resolution, native link or node execution.

```sh
p=research/work-items/RE-001-i3914-pair23-B-event-edges
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
tmp=$(mktemp -d work/uint-check.XXXXXXXX)
bash "$p/rebuild.sh" "$tmp/one"
bash "$p/rebuild.sh" "$tmp/two"
python3 -B "$p/verify.py" --objects "$tmp/one" "$tmp/two"
python3 -B "$p/verify.py" --check-registry
```

The last command reads all three local Git revisions one shard at a time
with lazy fetch disabled. The default replay uses the frozen snapshot.
The optional `--event-object` check needs the superseded candidate, which
is not in the tree.

[offline.log](offline.log) includes eight rejected corruptions and the
separate failure of the historical probe's full dependency manifest.
The two drifted parsers are not used in this packet. The two-build replay
checks the vendored source file entries separately. No progress gate,
registry or denominator changes are requested. Next, trace the order
argument's final word through its constructors and compare the generic
encoder's full variant handling.

