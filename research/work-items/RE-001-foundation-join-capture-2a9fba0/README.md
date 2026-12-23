# RE-001 #3906 · Cleanup of the initial slow-state join capture

Foundation, rust-core dependency. Linux x86-64 node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 21e3416e6a. Static ELF virtual addresses. No gate change.

## Evidence

The [join spawn](../RE-001-foundation-join-spawn-2b3aba0/) copies
848 bytes. Its first capture model emits 377 bytes for the cleanup.
Can the same-sized capture produce the native 141 bytes together with
the boxed state, channel and final group drops?

Four direct edges reach [0x2a9fba0, 0x2a9fc2d). The checker decodes
from each enclosing FDE to the indicated instruction.

| Parent | Site | Operation |
|---|---|---|
| 0x2a98740 | 0x2a987df | call |
| 0x2aaf100 | 0x2aaf175 | tail jump from Stage |
| 0x2b1df60 | 0x2b1f007 | call from poll |
| 0x2b3aba0 | 0x2b3ae14 | call from spawn |

The target loads the pointer at +800, takes the address at +808,
decrements the reference count through +48 and tail-jumps with
the address at +64. The landing pads enter at +70, +75 or +80 and
resume the remaining drops. The second call to the +64 group
returns to the unwind path. The payloads of the Arc pointers,
original alignment, exact types and source field names are unknown.

## Implementation and comparison

The probe extends the repository [boxed state](../RE-002-node115-perpdex-owner-drop/)
with a layout model for the capture. Declaration order supplies
destruction order. Niches place the shared owner and final group before the box.
At 0x2a987db the outer cleanup passes RBX + 0x58 to the drop.
The model uses eight-byte alignment, which permits this offset.
A trial forcing sixteen-byte alignment on Header, Shared and Block
also matched the drop, so these bytes alone do not determine alignment. The channel nests a receiver with its own
Drop and a count, following [consensus channels](../RE-008-node115-consensus-identity-batch-15/).
The group has a tagged pair at +608, another drop at +672 and
a shared owner at +712, following the
[248-byte cleanup](../RE-012-i3927-node-runtime-first-party-logic-wave12/).
The distinct Arc types retain separate out-of-line code. Front, Back
and Receiver have opaque Drop calls. Their effects are unmodeled.

| VA | Length | Raw equal | Equal outside fields | LSDA bytes |
|---|---:|---:|---:|---:|
| 0x2a9fba0 | 141 | 108 | 105/105 | 36 |
| 0x2ac3a80 | 3464 | 3087 | 3080/3080 | 276 |
| 0x2a93270 | 137 | 106 | 105/105 | 36 |
| 0x2abca20 | 248 | 200 | 200/200 | 52 |

Only the first row is new. All three direct helpers are in the
same post-ThinLTO object as the root. Their section indices are
checked against the root relocations. The boxed state's unplaced
hash matches the existing packet. No second credit for helpers.

The root FDE is at 0x1172c34, LSDA at 0x25798c. The comparison
checks CIE and FDE bytes apart from personality, CIE reference,
initial PC and LSDA fields, plus the complete object exception
table against #115. The nine four-byte text fields have addend -4.
PLT32 fields +15, +27/+91, +66/+123 and +131 select the box,
channel, final group and resume. GOTPCREL +47/+111 selects slot
0x64e7220 resolving to 0x5a8eef0, and +137 selects 0x64df4c0
resolving to 0x1680cab. See offline.log and census.json for the raw
comparison, offsets and hashes. Shifting the Arc within its 16-byte
field preserves length and changes bytes 34, 44, 98 and 108 outside
relocations. All 141 single low-bit mutations, all nine redirections,
a shifted window and shorter and longer extents are rejected.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e). Use fresh output
directories. The upstream rlib uses one codegen unit and the final
crate uses 16 with ThinLTO, opt-level 3, checked overflow and a
no-op linker. Neither the node nor the probe runs.

```sh
p=research/work-items/RE-001-foundation-join-capture-2a9fba0
bash "$p/build.sh" work/capture-a
bash "$p/build.sh" work/capture-b
bash "$p/build.sh" work/capture-shift --shift
python3 "$p/verify.py" work/capture-{a,b,shift} >work/capture.log
cmp work/capture.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Initial generation adds --write to verify.py and --register to
census.py, followed by make catalogue. No claim for transitive
callee identity, GOT or PLT placement, other data, vtables,
indirect xrefs or the full ELF. Next identify the shared owner
through the slow path at 0x5a8eef0 and the poll's initialization.
