# RE-002 · HTTP idle pool retention

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The two 379-byte [Wave 3](../RE-002-node115-zforks-wave3-byte-matches/)
retain callers agree on all 758 bytes, up from 742. The measured
ranges are disjoint from their helpers.

| Map retain | Tuple drop | Vector retain | Shared child |
| --- | --- | --- | --- |
| 0x1556770 | 0x154f000 | 0x153d2c0 | 0x15372b0 |
| 0x2a34470 | 0x29e8530 | 0x23176d0 | 0x22fd8d0 |

The locked network build reproduces the map code and the offsets of
both compiler fields. The drop symbol names a tuple of HTTP scheme,
authority and a vector of Hyper idle pool clients. The [comparison](linked-comparison.json)
retains the two nested Wave 3 negative results. Its tuple drop and
vector retain span 305 and 330 bytes, respectively. Neither has a
matching target FDE.

The [Wave 20](../RE-001-node115-wave20-unattributed-a-census/) tuple
drop and [Wave 4](../RE-002-node115-thinlto-wave4-census/) vector retain
archives supply compatible helper templates of 301 and 305 bytes.
Each has exactly two target candidates. Within each pair the drop and
retain helpers both call the same child twice. Each measured map
function has a sole outside caller that obtains a time value and passes
the table at offset 0x58. Both parent and map select the same nearest
drop and vector candidates. Those selections preserve both observed
pairs. This is a locality hypothesis tested by the four transfers.

No masks apply to the final comparison. All four swapped siblings,
four shifts by eight and 758 one-bit mutations fail. The
[field report](partial-comparison.json) has no unresolved fields.
No helper bytes, complete dependency version or higher-level idle
policy are claimed.

## Offline replay

Run the [HTTP map build procedure](../RE-002-node115-hashbrown-http-map-link/README.md#offline-replay)
through its locked Cargo build. Retain its shell variables and repeat
in a second fresh root. No captured binary or probe is run.

```sh
packet=research/work-items/RE-002-node115-hashbrown-http-retain-link
wave=research/work-items/RE-001-node115-wave20-unattributed-a-census
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/$target/release/deps" "$wave"
```

The [offline log](offline.log) records both replays.
