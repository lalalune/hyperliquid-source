# RE-001 #3929 — startup argument cells through the first cursor update

Foundation and node runtime linkage. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c9f2deb81e5d202e423e1374694e5c42ec13b7d3. MIT analysis.
Compiler bytes retain Rust Project Developers MIT OR Apache-2.0 terms.

## Evidence

Change types: non-ui

Test results: repository root on Linux x86-64, rustc 1.95.0,
Python 3.12, Capstone 5.0.7 and binutils 2.42. Cached crates required.

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/argv-handoff
bash "$q/../spawn-signal-exec/build.sh"
bash "$q/../spawn-parent/build.sh"
python3 "$q/check.py" >work/argv.log && cmp work/argv.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records FDEs, ELF VAs,
two-build section comparisons, compiler and placed hex, JSON metrics
and corruption controls. Text file offsets are VA minus 4096.
Static only. No captured executable or probe ran.

Proof of change: replace rust-std dependency node115-thinlto-5c9a530
at 0x5c9a530..0x5c9a709. Raw compiler 426, previous candidate 456,
placed 473/473. Retain ten previously linked fields via the pinned
[comparison](../lookup-callers/). Resolve five using S+A-P without masks.

* The [startup observations](../../RE-001-node115-startup-argument-handoff/)
  now connect compiler .init_array.00099 and target slot 0x63f36c8
  to both writer pairs and the reader. BSS layout from spawn-parent
  predicts ARGC at 0x6500000 and ARGV at 0x6500008. The reader uses
  the reverse order at +20 and +46. Null argv yields [8,8,0,8].
  The count bound equals floor(i64::MAX / 24).
* A unique-slot assumption failed. Three RELATIVE slots lead to
  0x5c8b150. The same growth symbol at Stash::allocate +104 selects
  0x64eb000 independently of the collector's +358 operand. The two
  other placements fail.
* Both 134-byte vector destructors match both templates after
  placement. The aligned compiler sequence String, LineSequence,
  OsString, pair predicts 0x5c73990 for OsString from the flanking
  census entries. Both cleanup calls (+441 and +461) confirm it.
  Substituting 0x5c73870 fails each independently. Controller may
  annotate node115-w20-unattributed-b-5c73990 with this OsString
  usage while retaining its equivalent String representative.
  No duplicate byte credit.

Four selected FDEs contain decoded calls through 0x64e1290. At
0x165deb4 the wrapper supplies rsp+8 as output and passes the same
address in rdx at 0x165decc. The consumer at 0x165dfb0 saves it in
r15. At 0x165e08e equality of +8 and +24 branches to 0x165e245.
Otherwise +8 advances by 24 before the first element load. The log
projects only this branch on synthetic zero, one and two element
buffers. It does not establish path dominance, full parser behavior,
first-party byte identity or a gate. Next follow the nonempty element
into the leading slash test at 0x165e0bd and its downstream consumers.
