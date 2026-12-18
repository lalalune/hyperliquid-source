# RE-010 #3925 | Place the six MessagePack vault struct readers

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline bbeecfa59c. Can all three copies of each reader be placed
using other readers, the typed JSON result and the constant pools?
Only these six existing vaults rows in fp-foundation change. The
original masked objects and registration metadata stay in prior_candidate.

## Reproduce

At the repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5, GNU c++filt and rustc 1.95.0 (59807616e). Static only.
Use fresh output directories because the upstream builder replaces
its own build and objects directories.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-rmp-pairs
r=research/work-items/RE-002-node115-elf-rmp-message-readers
for s in "$p" "$r"; do (cd "$s" && sha256sum -c MANIFEST.sha256); done
for d in work/v29rmp-a work/v29rmp-b; do
    CARGO_BUILD_JOBS=4 bash "$r/build.sh" "$d"
done
python3 -B "$r/replay.py" work/v29rmp-a work/v29rmp-b
python3 "$p/check.py" work/v29rmp-a work/v29rmp-b > work/v29-rmp.log
cmp "$p/offline.log" work/v29-rmp.log
python3 -m pytest -q tests/test_elf_rmp_message_readers_115.py
```

The two locked offline builds are shared with the typed JSON packet.
Both contain all original recorded models. For regeneration use --write,
then --register with check.py and run make catalogue. The checker uses
the prior JSON packet's target, frame and registry routines. No target,
linked candidate, visor or network action is involved.

## Observed matches

Each interval is a complete .text FDE and an object STT_FUNC. The two
calls per row are decoded from their enclosing FDE starts. records.json
retains those starts, comparison offsets, the original model index,
the per-operand witnesses, frame bytes and the placed.bin offset.
offline.log includes the raw body hashes and the field counts by source.

| Reader | Extent | Calls | Before | Placed |
|---|---|---|---:|---:|
| ParentVaultState | 0x1935380..0x19365e3 | 0x1851214 0x18bc20c | 4399 | 4707 |
| Ownership | 0x1c46fa0..0x1c484ec | 0x194a204 0x194a810 | 5152 | 5452 |
| ParentVaultState | 0x31a1270..0x31a24d3 | 0x2fd7e21 0x3042e5c | 4396 | 4707 |
| Ownership | 0x332a1f0..0x332b73c | 0x32e6344 0x32e6950 | 5141 | 5452 |
| ParentVaultState | 0x4903120..0x4904383 | 0x4828a84 0x488fb3c | 4394 | 4707 |
| Ownership | 0x4bc4210..0x4bc575c | 0x4974004 0x4974610 | 5151 | 5452 |

The compiled objects each match three sites after masking their four-byte
PC32, PLT32 and GOTPCREL fields. The placed bodies each have one hit.
The six placed CIE/FDE comparisons and 92-byte LSDAs are exact. Shared
CIEs receive no extra credit.

## Placement hypotheses and controls

After inspecting the image, erase all six bodies together. Predict the
474 fields before restoring them for comparison. Only fill original
zero object slots with the signed displacement S - P - 4.

* 360 references have one destination among other any_inner readers of
  at least 4000 bytes in the same area, grouped by relocation kind,
  addend and model role or constant. Split the areas at 0x2a00000 and
  0x46f0000. These are empirical partitions. Peer witnesses are field VAs.
* For six additional calls use the basis reader identified by the typed
  JSON comparison. Translate the Ownership probe's QuantityVisitor Ntl
  const parameter 0x17d4770 to its JSON counterpart 0x25decf0 when
  looking up that role. Simply ignoring the const parameter left two
  choices per area. The alternative 0x25de660 peer passes the mask and
  fails the raw comparison at all six sites.
* For 48 direct visitor calls take the corresponding member of three
  address-ordered records with that compiled role. For 12 GOT calls
  require one named callee and one relative relocation to it. Check
  the referenced records' FDE extents and hashes.
* Locate 18 switch tables by matching every signed table entry to the
  object model's relative destination. Include overlapping suffixes.
* For 12 descriptor fields take the first matching text and length
  descriptor above the area's shared Expected table for &str. The
  descriptor candidates are retained. Six mptc fields use a unique
  .rodata string. The 12 remaining fields use ptc immediately before
  the parent descriptor's text or f immediately before the peer b byte.

Reject both one-byte extent shifts, a one-bit change to each displacement
and the six alternative calls. Prior RE-002 role assignments are inputs
to this exercise. This does not establish a unique source graph, a
general linker ordering rule, independent helper or vtable identity,
or the component denominator. No extra credit for alias models, calls,
jump tables or dependencies. The aggregate gain is 28,633 to 30,477
equal bytes (+1,844) across six disjoint intervals. Gates stay open.
