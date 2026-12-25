# RE-009 · #3910 · Storage callers in four prior FDE-twin groups

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `a75b51a99d25661bbe74bc854e1bbaf11841283f`. All comparisons were
offline. The captured executable and the generated probes stayed unexecuted.

## Result and scope

[Unmasked placements](placed.bin) match 908 of 908 bytes in 17 whole
functions. The previous compiler inputs match 786 bytes directly and
784 of 784 outside the 31 four-byte relocations. Two bytes in those fields
were already equal. The [comparison](comparison.json) retains each original
and final difference vector. Placement gains **122 raw bytes** and changes
no function boundaries or owners.

The [unchanged Storage checker](../RE-009-i3910-storage-reference-check/)
accepts 28 of 31 references in the [primary Linux link](profile.log).
Its 14 code, seven data and seven symbol results are recorded separately
from the two `callees` and one `other` results. Those three remain open.

| [Proposal](proposal.py) selection | Functions | Raw before | Placed | Gain | Accepted references |
|---|---:|---:|---:|---:|---:|
| `same`, all references accepted | 15 | 520 | 610 | 90 | 23/23 |
| `dissent`, exact callers with differences deeper in the graph | 2 | 266 | 298 | 32 | 5/8 |
| `all` | 17 | 786 | 908 | 122 | 28/31 |

The [prior entries](previous.json) cover eight Foundation FDE twins and
nine upper twins from the original, second and ninth groups. Sixteen
registrations belong to `foundation`. The `0x37be350` dependency belongs to
`action-wire`. Every replacement preserves the entire prior candidate,
ID, owner, optional dependency, extent and digest. All 35 unwind spans
are [already registered](registry.log), including some within larger
windows. No new metadata window, Storage-owned byte, milestone, original
type identity, execution result or whole-node identity is claimed here.

## What was known before comparison

The inputs to [predict.py](predict.py) are [compiler.json](compiler.json)
and [redact.py](redact.py)'s exterior view. Known addresses select the
question. Rust sections and unplaced relocation triples supply the code,
with all 31 words zero. Three old labels already disclose TypeId addresses.
One older Debug mask names the canonical copy's string. The prediction
does not load these labels, the old destinations, target-body digests,
old comparisons or classifier records. This is a reconstruction from
disjoint fields, with earlier knowledge of the task's labels.

Before examining the selected operands the following [prediction](prediction.json)
was frozen at SHA-256
`f6ab4f70527872c1b01d3dfa504307a5a3105043d1c27780687724e1be9ea972`.
Both `0x55` and `0xcc` fills exclude the 17 bodies through alignment, 17
index rows, 16 complete frame gaps and one exception span. Two adjacent
downcasts share a frame gap. Index omissions follow the preceding function
and the compiler size. The exception gap ends at the next visible LSDA.
The whole ELF is read for the required digest and to create the redacted
view. Only [replay.py](replay.py)'s later comparison reads the held-out
records. The incoming scan verifies direct relative branches and selected
RIP-relative patterns against Capstone and enclosing FDEs. Its counts do
not cover dynamically computed calls or every possible reference encoding.

### Error identity

Each subject is an ErrorVTable +24 downcast. Its sibling +8 returns
a reference to the payload at +56 and an Error table. The **table's**
+56 method separately loads the 16-byte TypeId. The constructor points
to the same outer table. The getter, Debug and Display methods are
different functions from the downcast.

| Downcast | Constructor | Outer table | Reference | Error table | Getter | Constant |
|---|---|---|---|---|---|---|
| `0x14cba80` | `0x14cbe80` | `0x63fa258` | `0x14cb630` | `0x63f99c0` | `0x14c5a80` | `0x452650` |
| `0x4ece050` | `0x4ece490` | `0x649e4a8` | `0x4ecdc60` | `0x649de50` | `0x4e625b0` | `0x453a90` |
| `0x4ece080` | `0x4ece5e0` | `0x649e538` | `0x4ecdc90` | `0x649dfb8` | `0x4e62590` | `0x454940` |

All three receivers have no drop pointer, size zero and alignment one.
The paired strings identify `Nul` and the shell-quote failure, the
integer conversion error and the formatting failure. Among 43 disjoint
33-byte matches, 30 getters agree with the tested TypeId and **13 disagree**.
All three visible zero-sized examples agree. Message wrappers expose
a different type in the getter, so this rule is limited to the identified
unwrapped errors. The primary compilation independently instantiates the
three public types and emits both a typed constant array and the three
matching downcast operands.

The [twin35](../RE-009-i3910-twin35/) restore build supplies the [cached
dependency](shlex.json), shlex 1.3.0, features `default,std`. Both library
source hashes match the repository vendor. The [shared control](shared-objects.json)
reproduces its `f13f1c223d692412e9a0a90e3250fa23`. [provenance.py](provenance.py)
recomputes `01a9a8c4f355cbad` and `4476ca55770fb53a` from the
[RE-002 shlex units](../RE-002-node115-cargo-metadata-oracle/node-units.tsv)
and [anyhow units](../RE-002-i11387-typeid-version-rows/units.tsv).
The profile probe uses these package metadata values with vendored shlex
1.3.0, anyhow 1.0.86, `default,std` and anyhow `std_backtrace`. It emits
`78fc1d8e208bf91ab0918070417f0274` for QuoteError. The standard TypeIds
stay equal across builds. This confirms the package profile for this
probe. It does not identify all Cargo features or the node's package graph.

### Other placements

* `0x15382f0` tests four descriptor-shaped fields at offsets 12, 16, 20
  and 24 against −1. All four use the only `close` slot inside `.got`.
  The earlier Rust body and the [fresh probe](probe.rs) agree.
* `0x23203c0` has five disjoint 205-byte matches with five element tables.
  Its 3,467-byte checkpoint caller `0x25d3f20` has a single counterpart
  `0x59ffa30` after clearing 102 external fields. Both install the same
  two argument positions at +1728 and +1745. The first points to a sibling
  whose table anchors a contiguous run of 36 or 34 reference tables.
  The second in the visible caller selects the sole 23-byte adapter in
  its run. The corresponding local adapter `0x2d49480` is unique at
  `0x6433500` and performs the same loads and `str` Debug transfer.
  The compiler's `Vec<&String>` is a compatible layout.
* `0x37be350` is the zero-sized Debug callback of five formatting panic
  sites. The preceding 293-byte TryFromIntError method references the
  contiguous `TryFromIntErrorError` sequence. Eight of nine visible
  analogous pairs have that sequence. The ninth interposes other words.
  Requiring the sequence selects `0x79eb6b`.
* Three String Debug and five Display forms use the unanimous destinations
  of 22 and 58 separate peers respectively. Three paired Error tables
  also repeat the Display method in their supertrait table. The fresh link
  resolves Debug to `str` Debug and Display to `Formatter::pad`.
* `0x2cd4190` and `0x43034f0` have twelve visible copies with six pairs
  of owned and borrowed message targets. Two callers of the first also
  call `0x2a02000`. Two file readers reach four callers of the second
  and `0x43030c0`. Each owned target uniquely selects its paired borrowed
  helper. All fourteen scanned direct sites pass aligned stack arguments.
  The borrowed side is a static placement even where the aligned path
  selects owned formatting.
* `0x22ff1a0` has ten peer bodies. Six use a DB Arc release, four a directory
  Arc release. The caller `0x23702c0` allocates a 16-byte element and
  stores the result of `0x16961b0` at +8. The [registration analysis](../RE-009-i3910-arguments-link/)
  establishes an 88-byte allocation and cleanup of its token at +40.
  Only `0x64e2100 → 0x1697d00` releases the token through the same slot,
  checks the same Once and handles the weak count. The other candidate
  `0x1697b60` itself reaches that directory release. At the observed
  exceptional call the vector length is set to zero. This call provides
  type context and does not execute the element release on that path.

## Dissent, controls and replay

[objects.py](objects.py) checks all 17 full Rust bodies and all 31
relocation triples against the [primary link](profile-objects.json).
A local `Arc<File>` emits 243 bytes and two direct calls. A separate
[72-byte directory model](directory.rs) with its own Arc release emits
240 bytes and one GOT load shared by the normal and exceptional paths.
The modeled slow release is 78 bytes versus 286 at `0x1697d00`. Only the
vector caller matches. At `0x2cd4190` the two message bodies match
outside their fields. The [previous String analysis](../RE-009-i3910-save-followup/)
distinguishes their cleanup paths. [Two](msg2.log) and [four](msg4.log)
codegen units, with a separate [retention experiment](retained.log),
show that four units recover the owned-message reference and lose both
`0x43034f0` helpers. The borrowed constructor stays at 171 bytes versus
169 in the first family. The primary result never mixes links.
[All 124 classifier rows](alternatives.json) retain dissent. Only typed
roles from one profile supply [records.json](records.json). The classifier's
target displacement overlay is discarded before storing any record.

[cfi.py](cfi.py) derives stack advances, saved registers, return paths and
the three LSDA rows from unlinked instructions, checking against exterior
FDEs. Every generated frame, index row and logical LSDA agrees literally,
681 bytes. The compiled vector frame has four extra terminal `DW_CFA_nop`
bytes. The other 16 compiled frames agree after address resolution.
The 25-byte LSDA excludes three alignment bytes.

The [offline replay](offline.log) rejects 135 wrong candidate destinations,
31 changed reference targets, low-bit changes at each of 908 code and 681
metadata offsets, 102 attempts at hidden endpoints, 15 changes to outside
evidence and 139 ownership changes. The [Linux repeat](rebuild.log) used
one low-priority CPU and the existing locked twin35 dependencies. Rebuild
uses rustc 1.95.0 on Linux x86-64, Python with pyelftools 0.33 and Capstone
5.0.7, and the existing offline dependency cache. Generated programs stay
unexecuted. Run from the repository root.

```sh
p=research/work-items/RE-009-i3910-fde41
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
python3 -B "$p/proposal.py" same
python3 -B "$p/proposal.py" dissent
python3 -B "$p/scan.py" a75b51a99d25661bbe74bc854e1bbaf11841283f

# Optional fresh repeat with an empty output directory
d=$(mktemp -d)
bash research/work-items/RE-009-i3910-twin35/build.sh "$d"
bash "$p/replay.sh" --rebuild "$d"
```

The original audit needs the local baseline commit. Offline replay checks
either the original rows or their exact owner-preserving replacements in
the live registry. The proposal command emits JSON on stdout only.
