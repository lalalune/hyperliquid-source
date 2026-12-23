# RE-008 #3928 · Governance lock writes and outstanding staking bodies

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue snapshot `979e2fa219541d989738686f494d3d5c00d0d557`.
Addresses in this packet are ELF VAs unless marked Rust. No captured executable
runs. No gate or registration change is requested.

## Question and finding

The [vote-lock reconstruction](../RE-008-staking-vote-locks-4221ca0/README.md)
left a 667-byte Rust update against the 668-byte FDE at `0x4221ca0`. Do the
different iterator construction and deadline loads yield the same writes?

In [234 paired fixtures](vectors.tsv), all final heap fixtures and the ordered
addresses and widths of all heap stores agree. Each implementation wrote 5,776
selected rows, raising 2,452 deadlines. Even an unchanged row receives both
stores. The 10 missing-user cases read no deadline. **The read traces differ**
in all 72 cases with an existing user and an empty inner map. Node #115 reads
the three four-byte deadline words before asking for the first row. Rust
skips those loads when no row is returned. This is a difference on valid
allocated inputs, without claiming any caller-visible difference.

## Reproduce

From the checkout root with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0 (59807616e) with the x86_64-unknown-linux-gnu target.
The host was Darwin arm64. `rebuild.py` invokes rustc directly and uses the
earlier MIT packet's object extractor and source assembly. No Cargo graph or
final link is involved. The exact cross-build command is in [rebuild.log](rebuild.log).
The Darwin LLVM build rejects the original `-threads=2` option, so this run
omits it. The resulting raw bodies match the Linux packet in both builds.

```sh
p=research/work-items/RE-008-i3928-pair23-B-vote-locks
d=$(mktemp -d "$PWD/work/lock-3928.XXXXXX")
TMPDIR="$d" python3 -B "$p/rebuild.py" > "$d/rebuild.log"
python3 -B "$p/compare.py" > "$d/offline.log"
python3 -B "$p/audit.py" > "$d/audit.log"
for f in rebuild.log offline.log audit.log; do cmp "$p/$f" "$d/$f"; done
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

`compare.py --write` refreshes the vectors. `audit.py` reads the inventory and
the relevant records in the generated catalogue. Their hashes and the audit
results depend on the snapshot. `compare.py` checks the SHA-256 of the earlier
`census.json`, which holds the original Rust symbols, section data, relocation
records and the target and candidate disassembly of the decision. The shared
`tools/x86_115.py` digest was
`f646596998e8bab825bc2c74037ff4e106696b8001999755cd9f341ed466dd92`.

## Evidence

[offline.log](offline.log) contains the direct call bytes, target and object
digests, coverage and corruption outcomes. The decoded vote at `0x3c33f10`
calls the lock at `0x3c3423d`. The update receives the map in RDI, user in
RSI and deadline pointer in RDX. The map uses 20-byte keys. The ring lookup
call at `0x4221d91` reaches `0x4551930`. The two iterator calls at
`0x4221ea7` and `0x4221edf` reach `0x4505a10`. Each start and end is
checked against the target FDE. The only external contract reached is
lexicographic `memcmp`, checked against the GLOB_DAT symbol at `0x64dfb50`.

The outer B-tree places its 32-byte values at node offset zero. The pointer
starts at node minus 32 at `0x4221cfa`, adds 32 per comparison at `0x4221d40`
and on equality jumps directly to the inner tag load via `0x4221d57`.
Keys start at `+0x168`, length at `+0x246`, children at `+0x248`. A first
fixture with outer values at `+8` failed with an out-of-range map read.
The corrected fixture reserves `+0x160` for the outer parent, following the
[reward tree layout](../RE-008-i3928-reward-delegation-btree-emulation/README.md).
The outer lookup does not establish the parent field. The inner tree does
use a parent at zero, values at `+8` with stride 24, keys at `+0x110`, length
at `+0x1ee` and children at `+0x1f0`. The cases include wrapped and contiguous
rings, absent roots, leaves, and trees of heights one and two. The 143-row
trees exercise traversal across internal keys. These are synthetic map
shapes, with no claim about promotion policy.

The target reloads the deadline pointer at `0x4221e94` and its three words at
`0x4221e98..0x4221ea2`. The lock comparison treats word one as signed and
the other two as unsigned. For value base V the observed writes are four
bytes at V+16 followed by eight at V+8. The fixture oracle uses the
lexicographic maximum and checks all other bytes including amounts, tails,
neighbours and map headers. The labels day, second, fraction and stake are
inferences from earlier staking work. Some inputs put the high bit in the
last two words solely to distinguish signed and unsigned comparisons. These
are raw ordering tests, without a calendar-validity assumption.

## Implementation and comparison

`compare.py` uses separate interpreter images. The Rust image contains the
three complete clean-room STT_FUNC sections, with synthetic bases `0x10000`
(update), `0x11000` (search), `0x12000` (iterator). It has no target image
fallback. Four update, five search and four iterator PC32, PLT32 or GOTPCREL
operands use S−P−4 with synthetic destinations or slots. The two helpers also
match their full target bodies after placing their own recorded operands at
the target VAs. No shared mask, truncation or aligned-byte score applies to
the unequal update extents. The interpreter ran 179 of 182 update instruction
starts. The three omitted instructions are NOPs. It reached 130/137 search
and 108/146 iterator starts. Reversing signedness in each of the three
comparisons, or moving the write into the amount, changed the result on
each side. All eight corruptions were detected.

## Issue coverage and limits

[audit.log](audit.log) checks the [existing inventory](../RE-008-i3928-staking-function-inventory-115/README.md)
against FDE extents and rehashes the selected target bodies. Raw and
relocation classification comes from the catalogue. Its 697 counted rows
cover 1,088,382 bytes. The distribution is 252 raw, 422 relocation-only,
five unequal extents (69,467 target bytes), and 18 absent (82,936 bytes).
The vote-lock body remains one of the five. No first-party ownership is
inferred solely from proximity or from a call edge.

Of twelve starts named for matching in #3928, five are relocation-qualified.
Only `0x2c68bb0` counts here. `0x55f3d50` is action-dispatch, `0x3cd31a0`
and `0x3cd6a50` are foundation, and `0x3db7f00` is tagged rust-alloc.
The audit also checks all eleven named decoder or exchange leads and the
three vote_global bodies. All fourteen are outside this staking inventory.
Absence from the catalogue leaves the owner question open.

For the seven remaining starts the audit searches .text for E8 and FF15 calls,
checks each site by linear decoding from an enclosing FDE, and resolves
RIP slots through R_X86_64_RELATIVE. It finds 28 call sites.

| Target | Calls | Link | Counted here |
| --- | ---: | --- | --- |
| `0x36c8a10` | 6 | `0x64e7868` | no |
| `0x3c36ba0` | 2 | direct from `0x3c3d480` | yes |
| `0x4224b30` | 7 | `0x64e8d08` | yes |
| `0x36c93c0` | 3 | `0x64e50e8` | no |
| `0x3c3c260` | 6 | `0x64e7740` | yes |
| `0x422abf0` | 1 | direct from `0x3c3f780` | yes |
| `0x3c3d480` | 3 | `0x64e7f10` | yes |

Calls through registers, tail jumps, vtables and unrecognized FDEs are outside
the scan. The fixture result does not establish all paths, panic data, ABI
identity, unwind identity or a complete staking denominator. Next compare
the B-tree iterator initializer and the compiler's loop-entry loads while
retaining the empty-map read discrepancy as a regression case.
