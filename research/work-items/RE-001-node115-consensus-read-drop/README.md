# RE-001 #3929 | Consensus read cancellation at 0x5a5b3b0

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [timeout experiment](../RE-001-node115-consensus-timeout-chain/)
stopped at 915 bytes. A nested Rust future with a conditionally moved
packet reproduces the full [0x5a5b3b0,0x5a5b746) FDE. Of 918 bytes,
801 agree raw and all 778 outside the 35 relocation fields agree.
This gives one relocation-qualified interval in the consensus review.

## Callers and live state

The eight incoming direct transfers are two each from the task at
0x5a5b750, limit at 0x5a44740 and poll at 0x5a77350, plus one each
from 0x5a44a60 and 0x5a41a80. Replay checks their instruction bytes,
the poll copy lengths, and eight Location references in the poll.
The references include node/src/consensus/server.rs at 653:26 and
690:18 and the shared net_utils TCP reader and writer. The function
is absent from the RELATIVE addends. No vtable route is required to
explain those calls. Other indirect edges remain possible.

The timeout starts at poll +0xf20 and work at +0xf90. The caller's
own cleanup distinguishes two bytes separated by 0x80. Offsets below
are relative to poll and work respectively.

| Poll | Work | Poll evidence |
|---|---|---|
| +0x10d1 | +0x141 | set at 0x5a77f1f, tested at 0x5a78e55, cleared after 0x5a55ef0 at 0x5a78e6a |
| +0x1351 | +0x3c1 | outer reader state loaded at 0x5a778c0 |
| +0x1150 | +0x1c0 | inner reader state loaded at 0x5a77a0e |
| +0x1151 | +0x1c1 | cleared at 0x5a77ace and 0x5a78baa after conditional buffer release |
| +0x1168, +0x1170 | +0x1d8, +0x1e0 | size and pointer loaded in the sequences starting at 0x5a77ab3 and 0x5a78b8f |

Both release sequences skip the call for size zero and otherwise
use slot 0x64df4a0. In work, 0x5a5b412 selects +0x141 for rows,
0x5a5b4fa selects +0x1c1 for the read buffer, and both converge
on the indexed clear at 0x5a5b514. Both nonempty paths share the
deallocation at 0x5a5b50e.

## Experiment and controls

[build.sh](build.sh) keeps the previous task, Tokio timeout and
capture declarations. It removes the manual reader and clear guard
and inserts [reader.rs](reader.rs). A header wait, an intermediate
suspension and a body wait give states 3, 4 and 5. A conditional
move after the body wait gives the compiler a drop flag. A bool
in the captured metadata and a packet containing two words followed
by a Vec suffice to reproduce the layout. These are layout witnesses.
The original field types, state 4 behavior, timer implementations,
peer release ABI and actual receive logic are unknown.

* Changing the bool to an equally wide u8 produces 915 bytes.
* Holding the two words separately yields 918 bytes with identical
  relocation fields. Four fixed bytes at decimal offsets 326, 344,
  520 and 532 move the size and pointer reads 16 bytes too early
  on both paths. The poll loads independently exclude that layout.
* Using the typed peer Arc with an unwind-capable release gives 983
  bytes. The primary probe retains the abstract non-unwinding boundary
  at slot 0x64e6f40. Its target 0x5a8ddb0 has separate prior evidence.
* The single-unit build also reproduces the four enclosing functions
  and 0x5a4dd90. A separate four-unit ThinLTO build uses the batch 16
  Loaded records. Units 0 and 3 emit the same work text, each calling
  its own option helper and the same vector symbol in unit 2. Both
  options also call that symbol. The 94-byte and 183-byte helpers match
  the previously measured text and unwind data. These are compiler
  copies of the same comparison, counted once.

[Replay](compare_read.py) checks full STT_FUNC sections. It excludes
only zero four-byte PLT32 and GOTPCREL fields with addend -4. It checks
ordered Rust symbols, direct destinations, slots and RELATIVE addends.
The earlier Rows::drop symbol differs in Rust hash. Cross-build
comparison of ThinLTO names ignores promotion suffixes. Full bindings
are retained in [records](records.json). The single-unit work has one
fixed hit among 12 equal-sized FDEs. Every one-byte low-bit mutation
and either one-byte length change fails. The exception table matches
all 116 bytes. The decoder agrees on 200 instructions and 18 call-site
entries. Fixed FDE bytes agree outside CIE, PC and LSDA pointer fields.

## Inventory and limits

The review changes only this interval from unequal extent to relocation
qualified. Consensus retains 707 intervals, 170 raw and 499 relocation
qualified, with one unequal and 37 open. [Replay output](offline.log)
pins the regenerated TSV. Full component ownership, poll comparison,
transitive helpers, remaining data and indirect references, CIE identity
and a common linked build are open. No gate or registry edit.

Run the timeout experiment first, then from repository root on Linux
x86-64 with Python 3.12, pyelftools 0.33, Capstone 5.0.7 and Rust 1.95.0.
Only compiler outputs are inspected. The generated tasks.rs goes to
rustc on stdin to keep the source name stable across output directories.

```sh
set -eu
p=research/work-items/RE-001-node115-consensus-read-drop
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/read" "$d/deps"
    python3 -B "$p/compare_read.py" "$d/read" "$d/chain/members.tsv" >"$d/read/run.log"
    diff -u "$p/offline.log" "$d/read/run.log"
done
for f in tasks.rs normal.o split.o plain.o may_unwind.o members.tsv; do
    cmp "work/counter-a/read/$f" "work/counter-b/read/$f"
done
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_node115_consensus_nested_{arc_enum_drop,future_drop}_bytes.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the Python command to regenerate records.json.

## Eight-component review including the new work comparison

[Member list](review.tsv) and [comparison log](refresh.log) for registry
`09c885f002e7a0ffc04ccbfea3f1c901a2dc84b1`, with the above packet applied.
Use this table for the updated review. The original 10,075-member replay
above isolates the effect of the compiler change.

| Component | Intervals | Bytes | Raw | Relocation qualified | Unequal extent | Placed only | Open |
|---|---:|---:|---:|---:|---:|---:|---:|
| ABCI | 2160 | 857474 | 512 | 1629 | 3 | 1 | 15 |
| Consensus | 725 | 489377 | 170 | 519 | 1 | 0 | 35 |
| Constants | 45 | 36755 | 38 | 7 | 0 | 0 | 0 |
| Foundation | 6039 | 4687021 | 256 | 5656 | 11 | 0 | 116 |
| Node runtime | 791 | 574210 | 169 | 582 | 3 | 1 | 36 |
| Serialization | 192 | 101429 | 103 | 89 | 0 | 0 | 0 |
| Storage | 122 | 90931 | 39 | 83 | 0 | 0 | 0 |
| Transport | 244 | 155747 | 91 | 143 | 5 | 0 | 5 |
| Total | 10318 | 6992944 | 1378 | 8708 | 23 | 2 | 207 |

[refresh.py](refresh.py) rechecks the source and captured body hashes
and recomputes the 10,079 relevant registry comparisons with
`byte_progress.compare`. Each mask follows that window's recorded
relocations and any named linker relaxations. A registry comparison
does not independently resolve all its referents. The stronger work
binding checks are separate. The 243 retained intervals without an
aligned registry entry keep the earlier packet or open status.
Their byte metric columns are blanked with a dash. Among existing
open intervals, 42 serialization, 17 foundation and two consensus
comparisons now qualify.

* Of 246 additional full FDEs, 245 have an incoming reference in the
  [eight-way graph](../RE-001-node115-eight-way-closure/). Fourteen
  have RELATIVE slots and 47 have Location evidence. The remaining
  function without an incoming graph edge, [0x15689d0](../RE-009-node115-abci-program-label/),
  is reached through writable data. Replay checks the guard at
  0x22edebf, the address load at 0x22ee033 and the callback relocation
  at 0x64f0190. Count this node-runtime function once.
* The 420-byte ABCI suffix 0x141b1ff ends at 0x141b3a3, inside the
  existing comparison starting at 0x141b1e0. No extra member.
* Hold out 0x3bfbef0, 0x5a11970 and 0x5a11b80. Their foundation
  Location hints conflict with assets and orderbook assignments.
  Keep eight previous reader assignments under foundation and show
  the competing runtime and transport registry labels.
* Each distinct target start counts once, with pairwise disjoint
  extents. The family columns identify the first target with the
  same normalized code and the first also sharing recorded references.
  The latter groups the review into 8,880 families. Sharing a family
  does not erase a separately emitted function. Compiler copies for
  one target do not add rows.

The generated edges.jsonl gives incoming source, instruction VA, kind
and slot, outgoing instruction VA, kind, destination and slot, RELATIVE
slots including the read-only subset, Location records, mapped literal
references and entry labels. Addresses in JSON are decimal. Candidate
table edges use the eight-way layout heuristic. The boundary report
separates known dependencies and other owners from 1,497 distinct
unregistered destinations. The 10,647 unresolved branch sites and
6,757 indirect sites are counts under that scanner. They do not count
missing functions. Neither complete ownership nor a final value for
`total_function_windows` follows even for components with no open rows.

Run after the two builds above. Requires local Git history for the
pinned registry, previous entry maps and evidence whose hashes changed.

```sh
set -eu -o pipefail
p=research/work-items/RE-001-node115-consensus-read-drop
base=09c885f002e7a0ffc04ccbfea3f1c901a2dc84b1
mkdir -p work/review-index
git archive "$base" research/byte-windows.json research/byte-windows | tar -x -C work/review-index
for x in a b; do
    d=work/counter-$x
    python3 -B "$p/refresh.py" work/review-index "$d/read/members.tsv" "$d/review" >"$d/refresh.log"
    diff -u "$p/refresh.log" "$d/refresh.log"
    cmp "$p/review.tsv" "$d/review/review.tsv"
done
cmp work/counter-{a,b}/review/edges.jsonl
```
