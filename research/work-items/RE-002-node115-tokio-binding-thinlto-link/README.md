# RE-002 · ThinLTO task constructor placements

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static checks only. No node execution or new Rust compilation.

## Result

Six Cell::new FDEs match all 2,140 bytes. The original
[Wave 2](../RE-002-node115-thinlto-wave2-census/) and
[Z-forks](../RE-002-node115-zforks-thinlto-byte-matches/) compiler
candidates matched 1,956. The intervening
[ThinLTO placement](../RE-002-node115-thinlto-external-slots-link/)
increased that to 2,048. The net improvement after the earlier
placement is 92 bytes. The [linked code](linked-code.bin),
[report](linked-comparison.json) and [log](offline.log) keep
all six ranges and both comparisons.

## Evidence

* Apply the [paired caller method](../RE-002-node115-tokio-binding-link/)
  to the original unlinked inputs. Their prior licenses and
  results remain unchanged. For each prediction withhold the
  complete measured FDE. Eliminate the other sixteen tables,
  identify the opposite cleanup from the paired scheduler,
  and require unanimous shared field destinations among peers.
  The original and prior hashes in the reconstruction report
  refer to these unlinked candidates.
* Run the [independent verification](../RE-002-node115-tokio-binding-link/verify.py).
  Each of 46 field shifts fails with 47 differences in total.
  All 102 other table and cleanup choices fail with 193
  differences. Flipping one bit at each byte position fails all
  2,140 times. Neither the measured instructions nor their
  operands are masked in the comparison.
* [Check the earlier placement](check-prior.py) only after the
  complete predictions are available. At 0x15fc070, 0x15fc8a0,
  0x15fcff0, 0x15fd450 and 0x15fd750 all 23 previously placed
  fields match every byte of the new predictions. Replacing
  those 92 bytes alone in the original inputs reproduces all
  five intermediate digests. The Z-forks candidate at 0x15fc740
  was unchanged by the earlier placement.

Unmeasured methods, type identity and complete crate equivalence
remain unresolved.

## Offline replay

Use GNU readelf, Python 3.14, pyelftools 0.33 and Capstone 5.0.7.
Run at the repository root in two clean compiler archive exports.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-binding-thinlto-link
base=a33014b355f5db34786f6a688399d6d453874853
prior=2049bc1c05269b34d61cfe7ca904ba3a111aba79
for rep in a b; do
    w=$(mktemp -d)
    mkdir "$w/earlier"
    git archive "$base" research/byte-windows.json \
      research/work-items/RE-002-node115-thinlto-wave2-census \
      research/work-items/RE-002-node115-zforks-thinlto-byte-matches | tar -x -C "$w"
    git archive "$prior" research/byte-windows.json \
      research/work-items/RE-002-node115-thinlto-external-slots-link | tar -x -C "$w/earlier"
    python3 -B "$p/rebuild.py" --input-root "$w"
    python3 -B "$p/../RE-002-node115-tokio-binding-link/verify.py" --packet "$p" --input-root "$w"
    python3 -B "$p/check-prior.py" --input-root "$w"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
