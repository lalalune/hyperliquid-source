# RE-010 #3917 · Which B-tree insertion builds the deposit event record?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bridge, shared rust-alloc dependency. Reference 8310eb9258. Static ELF
virtual addresses throughout. No acceptance gate change.

## Evidence

The [allocation inventory](../RE-002-node115-alloc-evidence-inventory/open.tsv)
leaves 0x370d730 open. The deposit tracker at 0x368d380 calls 0x3f164a0
at 0x368dc91 after the event entry lookup at 0x368dc87. The first
or_default in the [linked Rust tracker](../RE-010-i3917-bridge-linked-decisions/)
takes this path. Its other or_default is for the inner payload.
The call at 0x3f16619 reaches 0x370d730. That callee calls the recursive
insertion at 0x370d7a4. Both 0x370d7c5 and 0x370d8e5 supply 1512 as the
allocation size. This is consistent with eleven 136-byte key and record
pairs plus a 16-byte header. The interpreted key and record types come
from the caller and the compiled cleanup symbols.

[insert.py](insert.py) reuses the independently authored decision build
and its lockfile unchanged. Both the complete insert and its recursion
match in one ELF. The unnamed relocation at recursion +5515 resolves
to the drop of (EventKey, Record) in the linked symbol table. The two
Record cleanups in the insertion are separate functions in both images.
The [wave 8 comparison](../RE-011-i3917-bridge-fde-wave8/) previously
left these recursion cleanup targets unassigned.

| Complete FDE start | Rust role | Raw agreement | Outside RELA | Fields |
|---|---|---:|---:|---:|
| 0x3f164a0 | Entry::or_default | 541/560 | 540/540 | 5 |
| 0x370d730 | VacantEntry::insert_entry | 482/523 | 479/479 | 11 |
| 0x34c8cd0 | Handle::insert_recursing | 5354/5568 | 5340/5340 | 57 |
| 0x34a6100 | Drop Record | 186/204 | 184/184 | 5 |
| 0x36d4a60 | Drop Record | 184/204 | 184/184 | 5 |
| 0x34a6e70 | Drop pair | 189/207 | 187/187 | 5 |

Only [0x370d730..0x370d93b](vacancy.bin) is added to the registry.
[twins.py](twins.py) checks every equal-size decoded FDE using the
corresponding compiler field offsets. The insertion has no layout twin.
The two Record drops share a layout and the pair drop shares one with
0x4531700. No additional credit for those or the other supporting bodies.

## Implementation and comparison

[records.json](records.json) preserves both build inputs' identifying
addresses, the unmodified compiler bodies, hashes, raw difference offsets,
linked references and frame records. Each excluded operand is a four-byte
.rela.text field. Direct calls and data references use the symbol value
and addend. GOT entries use the ELF dynamic relocations. The resume PLT
entry is checked against _Unwind_Resume. No placement or padding.
The insertion uses the 32-byte capacity assertion at 0x4585c0 and
node.rs:670:9 at 0x6465080. The allocation failure call through
0x64df490 resolves to 0x141e251. A panic during either cleanup uses
0x64df4c0 to reach 0x1680cab.

The CIE and FDE programs agree after checking the four-byte CIE, PC,
personality and LSDA references where present. The LSDA bytes agree.
At insertion offsets +432..448 and +450..475 the landing offsets are
+498 and +477 respectively. The first cleanup calls 0x36d4a60, the
second calls 0x34a6100. Their own protected calls land at +517 and
+492. The verifier rejects a truncated table, each of 523 one-byte
mutations of the insertion, truncation of each candidate and omission
or redirection of any one of the 88 fields.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0. The linked build uses an rlib,
the locked offline release profile, 16 codegen units, ThinLTO, overflow
checks and retained relocations. Both builds use fresh directories in
work/. Neither executable runs.

~~~sh
p=research/work-items/RE-010-i3917-bridge-event-vacancy
mkdir -p work
python3 -B "$p/insert.py" >work/vacancy.log
cmp work/vacancy.log "$p/offline.log"
python3 -B "$p/twins.py" >work/vacancy-twins.log
cmp work/vacancy-twins.log "$p/twins.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Use --write to regenerate records and --register to upsert the single
dependency window, then make catalogue. See [offline.log](offline.log)
and [twins.log](twins.log).

## Limits

The caller's panic Location is base/src/l1_map/entry.rs:64:17 vs
base.rs:175:63. Its ring alternative at 0x454b6a0 is 286 vs 285 bytes.
The tracker is 3933 vs 3823 bytes. The cleanup's tree iterator drop at
0x393a200 is 1920 vs 1872 bytes. No claim about allocator or panic
implementation identity, register-indirect data flow inside recursion,
global data, vtables, runtime behavior or the bridge denominator.
Next isolate the iterator drop in the same linked build.
