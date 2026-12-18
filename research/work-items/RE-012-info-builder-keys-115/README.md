# RE-012 #3921 · How approvedBuilders collects an owner's keys

Component `info-api`. Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference trees 3069337ca3 and e1a34f428e. All addresses are linked ELF virtual addresses.
Static comparison only. Neither captured nor rebuilt program was run.

## Evidence

The [approvedBuilders trace](../RE-001-node115-integration-20261217/approved-builders/README.md)
and [reader layout](../RE-001-node115-integration-20261217/builder-reader/README.md)
identify the request and the two approval representations. This packet adds
compiled comparisons of the reader, the vector construction and the owner lookup.

* Calls at 0x2a4e4da and 0x2a4e680 in the guard at 0x2a4e390 use slot
  0x64e7090. The R_X86_64_RELATIVE addend names 0x2ef4050. Its call at
  0x2ef4062 sends state +176 and the owner key to 0x2eeae10. A null
  return writes the empty vector words 0, 1, 0. On a hit, negation of
  the word at record +128 distinguishes the signed minimum. That arm
  prepares a tree iterator. The other arm prepares two spans with
  32-byte steps. The call at 0x2ef415f selects 0x2ee54f0.
* The collector checks tag 2 at 0x2ee5507. This arm swaps the two
  spans when the first is exhausted. The other arm calls 0x2f07b70
  at 0x2ee554f and 0x2ee5703. Both paths copy bytes 0 through 19,
  leaving the fee word behind. The first allocation takes the larger
  of four and the saturating successor of the remaining lower bound.
  The multiplication by 20 checks both high product bits and the sign
  bit. Empty input avoids allocation. The loop advances the output by
  20 and can grow it through 0x2ef3770. The exceptional exit frees
  capacity times 20 and resumes unwinding.
* [rows.rs](rows.rs) adapts the MIT iterator and auxiliary users in
  [margin rows](../RE-012-info-margin-rows-115/rows.rs). Record sizes,
  the 16-byte alignment and an always-present Option wrapper are model
  choices. The wrapper permits a local Vec before the final three-word
  transfer. A plain Vec return with map and unwrap_or_default gave a
  286-byte reader in exploration. The source return type is unresolved.
  No fee, owner table or serializer semantics beyond these observations
  are claimed.

## Implementation and comparison

| Full FDE, end exclusive | Raw equal | Fields | Placed equal | Role |
|---|---:|---:|---:|---|
| 0x2ef4050..0x2ef4186 | 302/310 | 2 | 310/310 | Reader |
| 0x2ee54f0..0x2ee5820 | 788/816 | 8 | 816/816 | Collector |
| 0x2f07b70..0x2f07d64 | 484/500 | 4 | 500/500 | Tree next control |
| 0x2ef3770..0x2ef37fe | 130/142 | 3 | 142/142 | Reserve control |
| 0x2ef3680..0x2ef3769 | 217/233 | 4 | 233/233 | Grow control |
| 0x2eeae10..0x2eeb13a | 771/810 | 10 | 810/810 | IndexMap dependency |

Two first-party windows and one vendored dependency, zero raw-equal,
three relocation-qualified. No credit for controls. [census.json](census.json) preserves
all original and rebuilt bytes, FDEs, symbol edges, field lists, placed
buffers, unwind records and controls. [bodies.bin](bodies.bin) contains
only the three unplaced object bodies. The checker follows the actual
reader and collector relocations. Each field must be four zeros with
the expected kind, symbol and addend. Placement uses destination minus
four minus field address with target-informed destinations, including
GOT slots for GOTPCREL. CFI agrees except four additional trailing zero
bytes on the rebuilt collector. All five LSDA call-site tables agree. The lookup has no LSDA and identical CFI.
The tree panic Location records and source string also agree.

Only the same-size single-start FDE scan masks those fields. The reader
is unique in 40. Four collectors match among 30. Substituting 0x3db9910
for the reader's callee fails placement. Neither this twin nor 0x3dd4ec0
or 0x5b874a0 receives credit. The tree helper is unique in 113, reserve
matches 35 of 204 and grow 37 of 210. Every placed body rejects a changed
first byte and each one-byte destination shift. The allocation controls
cover counts around minimum capacity, signed limit, product overflow and
saturating addition. Copying inside map instead of using copied() leaves
the raw reader identical but changes its collector to 1,234 bytes.

## Owner lookup

The direct call at 0x2ef4062 disambiguates this helper. Of 28 complete
810-byte single-start FDEs, only 0x2eeae10 matches outside its ten fields.
At 0x2eeae1e an empty map takes the null exit. A singleton compares bytes
232 through 251 directly. For larger maps the hash input is two full
words and a four-byte tail with length 20 in the high byte at 0x2eeaf1c.
A 16-byte control group at 0x2eeb028 yields candidate indices. A matching
empty marker ends the search at 0x2eeb0ca. A hit after the first check
at 0x2eeb066 still reaches the final bound at 0x2eeb0f5. The shift at
0x2eeb0f7 scales the index by 256. These observations support the
projection in src/info-api/src/position/builder_approvals.rs.

[lookup.rs](lookup.rs) uses the same 224-byte value size and 16-byte
alignment as rows.rs. Its opaque payload is never read. Separate object
compilation inlines the probe and keeps both bounds checks. The ThinLTO
reader build outlines get_index_of and gives only 560 bytes for get.
Increasing the ThinLTO inline threshold to 360 gave 786 bytes in trials.
With a jump-threading threshold of 1 it gave 810 bytes but 689 differences
outside fields. Neither trial supplies comparison credit. Using Rust
array hashing in the isolated build gives 794 bytes. The matching model
writes the 20 bytes directly. These builds do not establish that the
reader and the matching lookup coexisted in one original codegen unit.

The two overflow and bounds panic slots at 0x64df520 and 0x64df620 have
RELATIVE addends 0x1681da0 and 0x1680cbf. The five Location pointers
from 0x6461408 through 0x6461468 use RELATIVE relocations. With the
dependency source prefixes remapped in build.sh the checker compares
all five 24-byte records and path strings, including indexmap map.rs
762:26, map/core.rs 59:35 and hashbrown raw/mod.rs 88:9, 89:9 and 1886:29.
Without remapping the paths and their lengths differ. The pinned
IndexMap 2.10.0 and hashbrown 0.15.2 harness remains a build hypothesis.
The panic implementations, remaining data, vtables, personality, CIE,
full build graph and wire behavior remain open. No gate change. The other
approval lookup at 0x2b6e2b0 already has a separate dependency window.
Next reproduce both reader and matching lookup in one ThinLTO build.

## Reproduce

From repository root on Linux x86-64, use two fresh directories and the
versions in [offline.log](offline.log). Initial capture used `--write` on
the first comparison. An earlier trial control did not change the
multiline expression. The build now checks the substitution before use.

```bash
set -e
p=research/work-items/RE-012-info-builder-keys-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs" "$p/lookup.rs"
for d in work/i22A work/i22B; do
  bash "$p/build.sh" "$d"
  (cd "$d" && sha256sum --quiet -c keys.sha256)
  python3 -B "$p/census.py" "$d"
done
diff work/i22{A,B}/keys.sha256
```
