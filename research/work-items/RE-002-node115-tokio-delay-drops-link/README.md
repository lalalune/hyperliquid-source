# RE-002 · Tokio delay cancellation

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and archived compiler data only.

## Result

The [image](linked-code.bin) matches all 5,086 bytes of 44
complete FDEs, up from 4,133 before placement. Nine existing
records account for 1,330 bytes. Another 35 intervals add 3,756.
The [report](linked-comparison.json) records all 5,777 complete
FDE trials, including 5,732 rejections. The previously exact
96-byte body at 0x5cef7c0 receives no additional credit.

| Form | Bytes each | FDEs tried | Exact | Selected |
| --- | ---: | ---: | ---: | ---: |
| Sleep | 96 | 312 | 23 | 22 |
| Inner wait | 114 | 2,392 | 10 | 10 |
| Outer delay | 126 | 2,954 | 10 | 10 |
| Retry | 287 | 119 | 2 | 2 |

## Method and limits

* Replay compiler sections and field lists from
  [listen-bind](../RE-012-node115-listen-bind/). Check all nine
  earlier unlinked images, including the Sleep comparison in
  [client deadlines](../RE-012-node115-client-deadlines/).
  No new crate build or runtime check is claimed.
* Use all 35 exact 136-byte intervals in the separate
  [runtime drop packet](../RE-002-node115-tokio-runtime-drops-link/).
  The placement hypothesis pairs Sleep and Retry with the next
  timer in address order. Wait and Delay use the preceding one.
  At either end use the nearest available endpoint. Retry uses
  the next independently matched 209-byte I/O error drop and the
  final such drop for trials beyond that range.
* Resolve Arc cleanup and continuation slots from the separate
  136-byte body at 0x5cef850. Two independent callers at 0x14193f0
  and 0x14196d0 agree on the deallocation field. Only these
  disjoint references and previously matched helper coordinates
  contribute placements. The candidate rules were selected on
  this binary.
* The [checker](verify.py) independently replays all trials.
  Capstone checks all accepted operands against complete FDEs.
  No final mask is applied. Shifting each of 272 fields by eight
  changes 283 positions. Substituting 416 neighboring timers or
  other I/O error helpers changes 1,456. Single-bit controls
  fail at every one of 5,086 positions. See the [log](offline.log).
* Identical glue can arise for other concrete types. These are
  code matches only. The original 292-byte Retry at 0x2ab0370
  remains a length mismatch for this 287-byte candidate. Its
  initial cleanup path and this result receive separate treatment.
  No additional FDE lengths or full-library equivalence follow.

## Offline replay

Run at the repository root using GNU readelf, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. Supply the original registry
and archived compiler inputs in separate clean directories.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-delay-drops-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
      research/work-items/RE-012-node115-listen-bind/records.json \
      research/work-items/RE-012-node115-listen-bind/rebuilt.hex \
      research/work-items/RE-012-node115-client-deadlines/rebuilt.hex | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
    python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
