# RE-001 #3929 | Which listener drops belong to the three accept paths?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Snapshot
`65089554f09c5abd344c69ab73c51bb62e74a744`. Static analysis only.

## Evidence

The previous [outer connection drops](../RE-001-node115-outer-connection-drops/)
left the field at +0x198 opaque. Two other 313-byte FDEs share its nine
reference roles. Their state offsets and callees distinguish the three
instances. [Records](records.json) retain the complete target and source
bodies, reference fields, FDE bytes, LSDA, decoded incoming edges, Location
addresses, table bindings, tag operands and equal-size search results.

| Consumer | Table | Drop and poll slots | Accept poll | Accept drop | Sites |
|---|---|---|---|---|---:|
| connections | 0x64478d8 | 0x2a9e0f0 and 0x2ad5980 | 0x2afae20 | 0x2a9dcd0 | 3 |
| connections | 0x64478b8 | 0x2a9fca0 and 0x2ad6560 | 0x2afae20 | 0x2a9dcd0 | 3 |
| consensus server | 0x6447210 | 0x2a998b0 and 0x2afa140 | 0x2cc02d0 | 0x2a93410 | 15 |
| gossip RPC | 0x64b8500 | 0x5a5c3f0 and 0x5a5e290 | within 0x5a5e290 | 0x5a3a360 | 3 |

Each pair has unique RELATIVE references at table +0 and +24. The replay
checks size and alignment at +8 and +16. No RELATIVE addend points to the
three accept drops. All direct callers in the pinned FDE scan are listed.
The consensus count includes five sites in 0x2aacdb0, the triple cleanup
called only by 0x2afa140. That same poll calls 0x2cde180, which has all
nine direct calls to 0x2cc02d0. Both have consensus/server.rs line 242.
Both connection polls have connections.rs lines 192 and 224. Gossip has
gossip_rpc.rs lines 77, 89 and 107. All three accept poll contexts reference
net_utils/src/tcp/tcp_listener.rs line 17 and node/src/node_port.rs.

The consensus initializer at 0x2afab42 places three captures exactly
0x1c0 bytes apart. At +0x430, +0x5f0 and +0x7b0 they carry the strings
`consensus external tx`, `consensus network` and `consensus rpc` at
0x6061ec, 0x606201 and 0x606212. Both drop and poll pass all three
offsets to 0x2a93410. At 0x5a6004f the other initializer selects
`gossip rpc` at 0x93ab56 for the field at +0x890. Each sequence stores
the string address at field +8 and its length at +16, then clears the
tag at +0xe8. These loads and stores independently support the split.

* At 0x2a9dcd0 the state byte at +0xc9 agrees with 0x2afae44. State 3
  tests +0x198, +0x190, +0x118, +0x188 and +0x180. Each is also loaded in
  0x2afae20. The drop calls readiness via 0x64e71e0 with +0x140, followed
  by an optional indirect waker drop. State 4 checks +0x168 and +0x160,
  releases a scheduler handle, calls the timer drop at +0x100 and uses
  an indirect error destructor via +0xd0. State 1 returns directly, as in
  the [selected return analysis](../RE-012-tcp-context-port-115/CLEANUP-JOIN.md).
* Both wider instances read +0xe8. The five state-3 offsets increase by
  0x20. The gossip object starts at +0x890 in the enclosing future
  (0x5a5c437). The six loads match at that bias, including +0x978.
  Two calls bind the consensus copy to 0x2abc7e0 and the gossip copy to
  0x5a52490. Each timer calls its own scheduler cleanup, respectively
  0x2ab7550 and 0x5a4f0e0. The latter two bodies have 49 matches even
  with both Arc slots checked. Only their callers distinguish them here.

## Implementation and comparison

[probe.rs](probe.rs) uses Tokio 1.53.1 TCP accept and sleep, anyhow 1.0.86
errors held over retry, and a 184-byte result model. The context words,
flag semantics, captured values, port calculation and one-second delay are
probe choices. The 416 and 448 byte futures have compile-time size checks.
Only cancellation code is compared. This does not recover poll behavior.
The local and gossip builds use separate crate names and roots.

| Start | Bytes | Raw equal | Fixed equal | Role |
|---|---:|---:|---:|---|
| 0x2a9dcd0 | 313 | 279 | 277 | connections |
| 0x2a93410 | 313 | 279 | 277 | consensus |
| 0x5a3a360 | 313 | 286 | 277 | gossip |
| 0x2aacdb0 | 95 | 67 | 67 | existing consensus triple |
| 0x2abc7e0 | 136 | 112 | 112 | existing timer |
| 0x5a52490 | 136 | 117 | 112 | existing timer |
| 0x2ab7550 | 43 | 35 | 35 | existing handle |
| 0x5a4f0e0 | 43 | 37 | 35 | existing handle |
| 0x5a5c3f0 | 395 | 304 | 295 | enclosing gossip drop |
| 0x5a50010 | 73 | 56 | 53 | existing permit pair |
| 0x5a51090 | 80 | 60 | 52 | existing descriptor cleanup |

[rpc.rs](rpc.rs) separately models the enclosing 0xa50-byte gossip future.
It reuses the descriptor layout from outer-connection-drops and uses a
real Arc of Tokio Semaphore in each of two 800-byte fields. The two
Arc slow calls share slot 0x64e21f8, resolving to 0x5ce88c0. Both
normal and exceptional descriptor cleanup refer to close at 0x64dfe78.
The drop tests +0x888. State 3 checks +0xa25 and +0xa18 before calling
0x5a4b7b0 on +0x8e0. State 4 calls 0x5a3a360 on +0x890 before cleaning
up the descriptor at +0x860. Omitting the saved bind flag moves just
the first nested test to +0xa24. The 512-byte field at +0x20 reaches
0x5a59fb0. The client, tables, bind and accept fields here are stand-ins.
The standalone Tokio accept comparison above covers the latter callee
independently. The probes are separate compilations.

The comparator checks STT_FUNC sections against complete FDE ranges.
It excludes exactly 87 four-byte PLT32 or GOTPCREL fields with addend -4
across eleven functions and checks their destinations separately. Fixed FDE
content and 452 LSDA bytes agree. The CIE pointer, initial PC and LSDA
pointer are outside fixed FDE comparison. Bindings use target observations.
Independent placement, full CIE and personality linkage, indirect callbacks
and whole-ELF equality remain open. Each window rejects a low-bit change at
each byte and both one-byte extent changes. Exchanging either timer field
passes the fixed comparison and fails the binding check.

[Offline results](offline.log) include the negative builds. Default ThinLTO
matches both local 313-byte bodies but emits a 210-byte timer. An LLVM
import instruction limit of 5 reproduces the timer too. At 4 the two
accept drops grow to 321. These limits are experiments. A three-element
array produces a 103-byte loop. A tuple of three actual server futures
gives 95 bytes with all five references to the measured element drop.
The original source container is unknown.

The 24-byte capture uses two opaque words after the listener reference.
Replacing those words with a string slice and passing the observed names
also matched the code, but changed the gossip timer FDE length word
from 0x38 to 0x3c with four extra trailing zero bytes. The stricter FDE
check rejected that build. This sensitivity to padding means that the
comparison alone cannot distinguish the capture types.

## Inventory and limits

The [previous roster](../RE-001-node115-connection-captures/) is replayed
by digest, with the two outer comparisons applied. The output members.tsv
retains each interval, basis and historical status alongside the later
snapshot ID, owner and status. The last eight lines of offline.log give
the extended counts. Earlier lines are the inherited roster before updates.

| Proposed review set | FDEs | Raw | Relocation-qualified | Placed | Unequal extent | Untested |
|---|---:|---:|---:|---:|---:|---:|
| node-runtime | 769 | 167 | 563 | 1 | 3 | 35 |
| consensus | 706 | 170 | 494 | 0 | 1 | 41 |

Count the four new instances once per address under the observed consumer.
The [consensus mapped inventory](../RE-008-node115-consensus-mapped-inventory/inventory.tsv)
bracketed 0x5a3a360 as a residual. Its only direct callers are the gossip
drop and poll. This supports node-runtime allocation. Defining module
ownership across node_port and transport remains uncertain. The existing
triple and six rust-core helpers add no intervals. The eight inherited
sets now contain 10,070 disjoint review intervals. Historical
classifications and unresolved boundaries limit these proposals.
No registry edits or gate changes. Mixed-source polls 0x2afae20,
0x2cc02d0 and 0x5a5e290 and the enclosing drop 0x2a998b0
remain outside the roster. Next resolve the shared 0x5a59fb0 object and
compare the enclosing consensus drop with its three futures at +0x430.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, rustc 1.95.0, Git history and cached locked dependencies. The
build uses the foundation-blocking and file-mod-time-tracker harnesses
for dependencies. No captured code or generated driver runs.

```sh
set -eu
p=research/work-items/RE-001-node115-accept-cancellation
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for out in work/accept-a work/accept-b; do
    bash "$p/build.sh" "$out" "$out/deps"
    python3 -B "$p/compare_accept.py" "$out" > "$out/run.log"
    diff -u "$p/offline.log" "$out/run.log"
done
for file in members.tsv normal.o short.o; do
    cmp "work/accept-a/$file" "work/accept-b/$file"
done
for m in local gossip default low; do
    for f in work/accept-a/$m/$m.$m.*.rcgu.o; do
        cmp "$f" "work/accept-b/$m/${f##*/}"
    done
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `--write` after the output directory to regenerate records.json.
