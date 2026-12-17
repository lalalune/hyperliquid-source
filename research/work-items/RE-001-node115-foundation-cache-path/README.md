# RE-001 | Cache paths and startup write failures

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus integrated
Foundation and runtime work. Static target analysis. The offline builds
and smoke tests run independently written code only.

## From key to path

The [suffix packet](../RE-001-node115-cache-suffix/README.md) established
the ten-byte predicate. [CacheKey](../../../src/node115-base/src/data_cache.rs)
and the [runtime lookup](../../../src/node-runtime/src/artifact/cache.rs)
now reproduce the full function at 0x59429e0. The lazy configuration load
precedes the comparison. The two calls through 0x64df6e8 use the templates
at 0x43d024 and 0x44f615. Their argument pairs are a key and suffix
through 0x5616320, then two Strings through 0x58621b0. The first String
is the configured cham_dir at +24 and the second is the intermediate
filename. The resulting path is `{cham_dir}/hyperliquid_data/{key}.{suffix}`.
Only `abci_state` selects `rmp`. Text passes through verbatim, including
repeated slashes. The [artifact request](../../../src/node-runtime/src/artifact/update.rs)
uses the shared filename for its relative cache name.

| Direct call to path builder | Key | Continuation |
| --- | --- | --- |
| 0x595b00f | node_metadata | 0x595b033 reads via 0x50db530 |
| 0x4ec7256 | node_artifact_2 | 0x4ec727a reads via 0x50db530 |
| 0x5942c17 | node_artifact_2 passed at 0x4ec77c6 | 0x5942c2f writes via 0x50de520 |
| 0x4e4cea2 | node_artifact_2 | 0x4e4cec6 writes via 0x50de520 |

The two read sites share base/src/data_cache.rs line 97 column 9. The
write sites share node/src/artifact.rs line 77 column 31. At 0x5942c00
the writer saves RDX, forwards it as the fourth argument at 0x5942c2f
and supplies it again in R8 to the unwrap failure at 0x5942c7e. The poll
path has an equivalent failure call at 0x4e4d405. The configured writer
takes a callback so the path, location and failure behavior can be tested
without performing storage operations. The artifact I/O trait remains
the boundary for caller-supplied persistence.

## Comparison and limits

[Records](records.json) retain 298/350 raw equal bytes for the builder
and 156/186 for the write wrapper. All other differences fall within
four-byte PC32, PLT32 or GOTPCREL fields read from the objects. The
[verifier](verify.py) checks all 33 operands across eight complete FDEs,
including both tables, the 88-byte initial cell, the initializer address,
formatted literals, import destinations and source locations. The two
existing Display and Debug matches are rechecked separately. Four new
dependency bodies total 232 bytes. The external ABI probe is 262 bytes
against 1,542 at 0x50de520. The serializer, reader, configuration
initializer and full caller bodies receive no credit here. The first
standalone library build retained an extra return-register move (353
bytes). The [driver](driver.rs) keeps the call in one Rust crate.

[Validation](validation.txt) covers two independent builds, corruption
controls, success and failure callbacks, and both concrete keys under a
fresh temporary HOME. The accumulator replay changed an LLVM symbol suffix
only. Both refreshed builds preserved its 7,876 bytes. These comparisons
leave full Foundation identity open. New code is MIT. Dependency licenses
remain unchanged.

## Replay

Use a pinned offline cache and fresh output directories.

```sh
p=research/work-items/RE-001-node115-foundation-cache-path
for rep in c d; do
    w=work/cache-path-$rep
    CARGO_TARGET_DIR="$PWD/$w/deps" cargo +1.95.0 build --offline --locked --release -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml
    bash "$p/build.sh" "$w/build" "$w/deps/release/deps"
    python3 -B "$p/verify.py" "$w/build"
    bash "$p/smoke.sh" "$w/build"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml \
    --test artifact_and_streams --test gossip_artifact_cache --test gossip_artifact_retry
```
