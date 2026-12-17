# RE-002 #3929 · Hyper send-request Map cleanup

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The complete 11-byte FDE at `0x1732e10` matches the unmodified LLD output at
`0x1d8050` of the [0.3.31 TLS probe](../RE-002-node115-tokio-result-streams/).
The compiler section matches 7 of 11 bytes before linking. Its only relocation
is PLT32 at +6. The linker supplied all four remaining bytes in its own
layout without information from the node. Removing the object field fails
the masked comparison. Changing any one byte fails the linked comparison.

## Attribution and limits

The compiler exposes two symbol names on this one section. Both name
`futures_util::future::Map` around `PollFn` in Hyper's send_request.
The names differ in their connector, HTTP or HTTPS. The comparison leaves
the connector unresolved and counts only one section once.

Node vtable `0x640e0c8` binds a 112-byte, alignment-8 receiver to this cleanup
and a five-byte poll jump at `0x1715a20`. The jump reaches `0x16d7640`, a
254-byte FDE that tests the same state byte at +104. Both matching local
tables have the same receiver layout and the same checks in their poll path.
The preceding 120-byte receiver has a separate 233-byte cleanup.

Three source locations in the poll path independently support this assignment.
The line, column and source suffixes match the local futures-util 0.3.31 and
Hyper 0.14.16 probe. The node carries the following path suffixes.

| Location record | Source suffix | Line | Column |
| --- | --- | ---: | ---: |
| `0x640a608` | `z_vendor/futures-util/src/future/future/map.rs` | 62 | 17 |
| `0x640ece0` | `z_forks/hyper-fork/src/client/pool.rs` | 507 | 29 |
| `0x640a5f0` | `z_vendor/futures-util/src/future/future/map.rs` | 58 | 49 |

The checker also tests the three message literals, the repeated panic and
error calls, and the 11 reached code extents in poll. These results support
a fork relationship at these sites only. They leave its revision and wider
differences unknown.

The exact cleanup jumps to a different-size helper. The linked probe reaches
a 243-byte Pooled cleanup with a 188-byte nested option. The node reaches a
238-byte helper at `0x172f2b0` with a 213-byte nested cleanup. Another
compiler section with the same Pooled symbol before the LLVM suffix matches
the 238-byte target outside its recorded fields, including a 213-byte
nested cleanup extent. This separate comparison supports attribution.
It supplies no bytes to the linked comparison. [Records](records.json)
retain the mismatch, the alternate section and all unmasked counts. There
is no helper, table, neighboring function or whole-dependency credit.

## Replay

Use the paths from the [Result probe](../RE-002-node115-tokio-result-streams/README.md)
and its prerequisites. The two retained medium links have SHA-256
`3b1eb6d437dda954fd32eff1d5766b679e294a574fae4ef6745b49ffabdd2925`.

```sh
packet=research/work-items/RE-002-node115-tokio-map-send-raw
(cd "$packet" && sha256sum -c MANIFEST.sha256)
for k in a b; do
    python3 -B "$packet/compare.py" --http-dir "work/http-pairs-$k" \
        --baseline-dir "work/http-tls-$k" --target-dir "work/http-tls31-$k" --strict-local
done
```

The two independent roots reproduced the [offline log](offline.log), object
metadata and both body files. To rebuild a fresh 0.3.31 TLS root, replace
`--strict-local` with `--build` and set an unused target directory. No
compiled probe or captured binary ran.
