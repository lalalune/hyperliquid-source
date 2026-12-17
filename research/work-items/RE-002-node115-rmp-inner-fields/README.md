# RE-002 · MessagePack dispatch calls in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This comparison covers the 864 unresolved rmp-serde 1.3.0 `any_inner`
FDEs from the [shared-field replay](../RE-002-node115-rmp-inner-shared-link/).
The three [recursive dispatchers](../RE-002-node115-rmp-recursive-link/)
already matched and keep their placements. The measurements below include
all 1,778,152 bytes of the other 864 functions. None matches in full yet.

| Source stage | Equal bytes | Unequal bytes | Unplaced fields |
| --- | ---: | ---: | ---: |
| Original Rust 1.95.0 compiler output | 1,656,584 | 121,568 | 31,744 |
| Shared switch, location and function references | 1,732,626 | 45,526 | 12,702 |
| With numeric and local cleanup calls | 1,736,354 | 41,798 | 11,768 |

The [previous registry entries](previous.json) preserve the three original
censuses (707 any-inner, 151 standard visitor and six JSON instances).
The 79,770 additional equal bytes include 76,042 from replaying the earlier
work and 3,728 from this call analysis. The [new image](placed.bin) keeps
the original four zero bytes in every remaining field. The [report](comparison.json)
retains the exact relocation types and addends, independent predictions,
witnesses and failures. Every remaining field contains a difference and
every difference is within such a field.

## Independent checks

* The replay verifies each source template, the earlier report and image,
  and the signed target's frame extents. It excludes all 867 callers from
  the search for other direct calls and jumps.
* A numeric GOT reference is eligible only when its compiler section
  matches one complete FDE outside the original relocations and that
  callee has a unique dynamic slot. The unplaced source hash must agree
  with the earlier independently placed helper. The full callee must also
  match without a mask. Four helpers at `14bae70`, `33d3d90`, `33e3dc0`
  and `349b3f0` predict all 24 eligible references.
* Three compiler sections for dropping `rmp_serde::decode::Error` give
  the same seven candidate FDEs outside compiler fields. For each caller
  use the nearest outside direct reference to those candidates. Decode
  from its owning FDE to verify the instruction and destination. This is a
  locality hypothesis. The 910 accepted predictions break down into 14 at
  `14a8a00`, 452 at `189f500` and 444 at `48736b0`. The helper bodies
  themselves receive no new credit. All 5,460 alternative targets fail.
* All 440 [rejected predictions](rejected.bin) point elsewhere than the
  observed target `30273d0`. In that helper the instruction at `30273e9`
  adds eight to RDI. The corresponding instruction at `189f519` loads
  the qword through RDI plus eight. This difference is outside the
  compiler relocation fields. Recovering the other code generation
  variant remains open. The observed address is recorded only after
  comparison and never used for placement.
* Shifting each accepted target by eight fails. Corrupting one resolved
  byte per caller fails the comparison with the residual fields excluded.
  The offline logs cover two independent compiler output directories.

## Replay

Follow the [three locked builds](../RE-002-node115-rmp-inner-shared-link/README.md#offline-replay)
through the shared-field replay, retaining the temporary directory and
target variables. Use Python 3.14, pyelftools 0.33 and Capstone 5.0.7.

```sh
p=research/work-items/RE-002-node115-rmp-inner-fields
git show d4e849fc51c35a1d1fa997530878a94a098fb425:research/byte-windows.json > "$tmp/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/rebuild.py" "$tmp/target/$target/release/deps" --registry "$tmp/base.json"
```

## Census replay

The first combined verification failed eight checks. The collections
and BTree verifiers reported their new placements at `26d5700` and
`26d7e10` as occupied by another packet. The three MessagePack verifiers
also rejected their own comparison or archived rows at `14a9ad0`,
`14ac270` and `49467a0`. The scanners already excluded their own IDs
from the registry but treated the corresponding files as new claims.
They now recognize the same pinned placement by file, ID, full extent
and digest, with separate checks for the archived input. A changed
digest, file, ID or end address still fails that identity check. The
original census data, code archives and skipped intervals are unchanged.
