# RE-002 · Tokio ThinLTO bindings and prior slot checks

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This static replay uses archived compiler outputs. No node ran.

## Result

Eight ThinLTO OwnedTasks::bind methods match all 3,395 bytes.
The unlinked candidates matched 3,091 bytes. Seven were already
partially placed in the prior registry, raising the starting
count there to 3,243. The [report](linked-comparison.json) records
every placement, prior hash and control digest. The [packed code](linked-code.bin)
and [log](offline.log) cover the same eight complete FDEs.

## Method and limits

* Read seven original [Wave 2](../RE-002-node115-thinlto-wave2-census/)
  sections and one [zforks](../RE-002-node115-zforks-thinlto-byte-matches/)
  section. The [paired caller analysis](../RE-002-node115-tokio-paired-tasks-link/)
  recovers fourteen scheduler pairs. Each method withholds its
  own FDE. The other thirteen same-scheduler tables and opposite
  callback identify the remaining table. The other arm's cleanup
  determines the matching release helper with one Arc slot
  switched. Shared fields require unanimous peer predictions.
  Only the helper shape clears external branch and RIP-relative
  operands. Final comparisons are unmasked.
* Complete all predictions before loading the
  [previously placed slots](../RE-002-node115-thinlto-external-slots-link/).
  For each Wave 2 method check the registry's prior candidate
  against the original row, partition the original ELF offsets
  into placed and remaining fields, then apply only the placed
  predictions to the original unlinked image. Require equality
  with the entire partial predecessor. All 38 prior fields agree.
  The zforks predecessor still holds the original unlinked body.
  Each record keeps the original digest in `prior_sha256`
  and the later partial state separately under `previous`.
* The [verifier](verify.py) checks GNU readelf and Capstone,
  reconstructs prior images from the independently checked
  operands and checks every predecessor. Shifting each of
  76 fields by eight bytes changes 76 positions. Substituting
  other tables or the opposite cleanup rejects 112 images
  with 215 changes. Flipping a bit at each position separately
  rejects all 3,395 corruptions.

These eight archived methods extend the fifteen census
placements. No new compilation or original package revision
is claimed. The remaining five layouts are outside this count.

## Offline replay

Run from the repository root with GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The two input roots are clean
exports of the pinned archived compiler data.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-paired-thinlto-link
base=a33014b355f5db34786f6a688399d6d453874853
partial=9c18133a4cea5e38bed9a18712c083cf762587ac
for rep in a b; do
    w=$(mktemp -d)
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-thinlto-wave2-census \
      research/work-items/RE-002-node115-zforks-thinlto-byte-matches \
      | tar -x -C "$w"
    git archive "$partial" research/work-items/RE-002-node115-thinlto-external-slots-link \
      | tar -x -C "$w"
    git show "$partial:research/byte-windows.json" > "$w/previous.json"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/verify.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
