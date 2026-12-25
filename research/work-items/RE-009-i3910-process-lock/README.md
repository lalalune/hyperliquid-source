# RE-009 / #3910 · one argument cell and one directory registration lock

Can the actual directory owner, registration token, argument cache and
release paths coexist in a single linked program with the mutex layout
of the Linux x86-64 node **#115**? The target SHA-256 is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Source and observations

The node addresses the same lock byte at `0x64ffe60` from strict
registration and release. Tree operations take its address plus eight.
The acquisition and guard cleanup use the slow paths at `0x5bb59d0`
and `0x5bb5650`. The [prior layout experiment](../RE-009-i3910-arguments-link/)
still produced a std poison check in this path.

`src/node115-base/src/registration.rs` uses the already locked
parking_lot dependency in the integrated tokio-supervision graph.
The build without that feature retains the std guard with poison
recovery. Both variants still use one process static. The directory
owner, publication wrapper, runtime argument helper and build-mode
cache now share the argument owner and predicate. The constructor's
normal and cleanup paths use the same registration as base. The two
checks for redirection still occur at their original points. See
[the native link and behavior tests](../RE-009-i3910-native-join/)
for the ordinary Cargo graph.

[probe.rs](probe.rs) retains eight real entry points by address.
No body is copied into the link. The probe and captured image are
only read as ELF files. The selected link uses rustc 1.95.0,
LLVM and LLD 22.1.2, ThinLTO, checked overflow, jemalloc and two
node115-base codegen units. [build.sh](build.sh) lists every flag,
including the import and specialization settings used in the
argument experiment. This is a compiler comparison, and the exact
build settings of #115 remain unknown.

| Link | Cached initializer | Directory constructor | Arc paths | Registration | Release |
| --- | ---: | ---: | ---: | ---: | ---: |
| #115 and selected | 2,364 | 1,401 | 231 / 286 | 442 | 347 |
| Default LLVM options | 1,468 | 1,401 | 231 / 286 | 442 | 347 |
| System allocator | 2,538 | 1,397 | 212 / 256 | 442 | 339 |
| Standalone std guard | 2,364 | 1,401 | 231 / 286 | 581 | 434 |

## Comparison boundary

The [raw records](records.json) and [offline log](offline.log) cover
15 functions, including the 19-byte guard drop at `0x1569a40` and
the 885-byte slow unlock with its 22 fields. Raw linked bytes agree at
6,154 of 6,965 positions. The compiler describes 228 four-byte fields
(97 PC32, 33 PLT32 and 98 GOTPCREL) referencing 84 destinations.
The 6,053 remaining bytes all agree. The replay verifies the offsets,
types and roles independently in the linked ELF and uses the supplied
target placements from [the argument graph](../RE-009-i3910-arguments-link/),
[registration records](../RE-001-node115-foundation-registration/)
and [parking_lot comparison](../RE-002-node115-parking-lot-link/).
With those destinations the 6,965 bytes agree. This is a placement
check. It gives no new address, registered byte or full-link credit.

The replay follows the one-time initializer, cache fields, vtable,
jump table, strict and release calls, guard cleanup and three distinct
token drop aliases. For exception handling it compares normalized
CIE and FDE programs and 39 call sites in 301 bytes of LSDA. Terminal
padding after the last instruction differs by four no-ops in opposite
directions at `0x1696780` and `0x1697d00`. It uses the end of the CFI
program to delimit that padding. The following differences remain open.

* Five local source positions differ. The two singleton positions
  `12:13` and `46:13` resolve to `registration/token.rs` at `23:9` and
  `76:13`. The directory site `21:9` resolves to `directory.rs:34:9`.
  The build-mode sites `28:13` and `30:26` resolve to `52:13` and
  `54:26`. The observed paths remain in the records.
* Three parking_lot_core paths differ while their line and column pairs
  agree at `352:5`, `352:45` and `363:23`.
* The two map callees are 2,734 and 956 bytes in this link versus
  359 and 314 bytes at `0x153a130` and `0x153aa70`. [The isolated
  pair](../RE-009-i3910-treemap37/) tests those bodies separately.
  Slow acquisition is 1,709 bytes here versus 1,693 at `0x5bb59d0`.
  Symbol and call evidence cannot establish those three bodies in
  this link. The complete executable, unwinding through all helpers
  and full storage acceptance remain open.

## Replay

From the repository root with the pinned node, Python, Capstone and
pyelftools available, run the following.

```sh
p=research/work-items/RE-009-i3910-process-lock
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" --self-test
```

The negative controls alter each of the 228 displacements separately
and exercise 14 structural changes. The [fresh-link log](fresh.log)
also checks the saved records against a new extraction of all four
ELFs on the original builder outputs. To build them on Linux x86-64
with the locked dependencies already cached, run the following.

```sh
mkdir -p work
bash "$p/build.sh" work/i3910-process-lock
python3 -BO "$p/replay.py" --self-test --links work/i3910-process-lock
```

Link maps, absolute addresses and build paths can vary. The last command
validates both sets and reports separately whether the complete records
coincide. [links.log](links.log) records the Boat build with trailing
spaces removed from the four printed commands. Its original SHA-256 was
`5436f8ae4cebd8f625ad1ed404f008cd8891d3088efe24565efeffe4452b5828`.
The four profile logs retain compiler output. [project.py](project.py)
restores pinned inputs for ten earlier comparisons in new private
directories. It makes real copies of the patch targets, skips unknown
postimages and requires every historical source hash before proceeding.

## Historical replay blocked by changed inputs

The [LZ4 reader](../RE-009-i3910-blocks41/) changed one input of
`spec35`, `body-link` and the two [argument builds](../RE-009-i3910-arguments-link/).
All four previously passed. Each stopped at the same file digest after
integration. The [replay log](lz4-replay.log) shows the failures and
the new runs. The scripts now copy the block reader into the private
tree and reverse [one change](../RE-009-i3910-arguments-link/lz4-reader.patch)
only at the known new digest. The previous manifests still apply in
full. The helper refused a symlink and a second hard link and left an
unknown source unchanged. The 169, 178, 529 and 552 original hashes
all pass again. Run the two commands in the argument packet and
`project.py spec35` and `project.py body-link` with separate fresh paths.

The [pin log](pins.log) records the first repository verification
failure, six dependent comparisons and both versions of the affected
hashes. Four scripts or manifests directly refer to publication, and
two pin the build-mode source. The quoted-word check stopped at
`0x5c67050` because it required the original compiler label on the
latest placement. The [checker](../RE-012-i3929-send-slack-alert-shlex-quoting/check.py)
now reads the original shlex compiler excerpt, its partial placement
and the mask-free 1,284-byte result. It checks both older relocation
lists and rejects substitution of the source, predecessor or owner.
All six static comparisons passed after this repair. Their existing
fixture logs remain unchanged. The native suite separately exercises
publication, shell capture, checkpoint discovery and build-mode
handling using temporary files.

The clock and generator changes affected DB inputs in two more graphs.
In addition the merged reference checker and exact-copy policy no longer
matched seven compiler manifests. The [comparison patch](comparison.patch)
restores only the three changed comparison sources. Both that operation
and the [publication input recovery](../RE-009-i3910-staging-word/) check
postimages and then require every original hash. The [nine replays](pinned-comparisons.log)
cover the original counts, including the 178-file body link.

```sh
set -eu
p=research/work-items/RE-009-i3910-process-lock
out=$(mktemp -d)
for label in spec35 liner35 position35 body-link context35 twin35 archive-dir32 buf36 scalar36
do
    python3 -BO "$p/project.py" "$label" "$out/$label"
done
```
