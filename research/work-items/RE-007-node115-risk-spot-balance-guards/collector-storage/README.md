# RE-007 #3916 • Which spot rows reach the guard?

Risk, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c59d2f4e1edcbf3739794625ed035b3c77adf897.
Independent MIT Rust in src/node115-risk-spot-balance-guards/src/{lib,storage}.rs
and tests/storage.rs. Previously a caller supplied a finished ring or tree.
Now a producer supplies rows and the guard receives the total of retained
values for the second token. The existing RE-001-parallel-map-3c6d480
comparison covers a representative collector. This checks the risk path
against interpreted storage decisions and actual retained operands.

## Reproduce

From the project root, Linux AMD64 with Python 3, Capstone, GNU readelf
2.42 and rustc as logged. Existing Cargo.lock. Only rebuilt Rust runs
natively. Temporary builds use rustc --edition=2021 -O.

    p=research/work-items/RE-007-node115-risk-spot-balance-guards
    for part in collector-dedup collector-storage; do
        python3 -B "$p/$part/replay.py" | diff -u "$p/$part/offline.log" -
    done
    (cd "$p/collector-storage" && sha256sum -c MANIFEST.sha256)
    cargo test --release --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml

## Evidence and limits

offline.log gives ELF VA bytes for the complete collector and insertion
sort FDEs. See collector-dedup for the call from 0x3bf467e and the leaf
at 0x3d9b8d0. For 2..20 rows the interpreter follows 0x3c6deed into
0x4371cb0. Both comparison sites use 20-byte memcmp via 0x64dfb50,
modeled by unsigned byte comparison. Equal keys skip shifting. For 21+
the resolved 0x36f11f0 call is modeled as stable key sort, an assumption
consistent with the foundation comparison. Inputs descend cyclically
with unique value pairs, differing in key byte 19. Producer 0x3d9d170
is a fixture hook with spare capacity. The actual dedup leaf runs in
the interpreter for every case. At 0x3c6de5b the updated count selects
the ring through 64. Hooks capture the zero-head deque before shrink
at 0x4562de0 or the 40-byte iterator before tree build at 0x388e630.
The latter returns to a bit-63 tag store. The hooks do not allocate.

Two replays matched. Each log line gives input length/key span, branch,
count and retained key suffix=value words. 98/98 agreed with Rust.
Using <64 lost seven matches. Branching on original length lost twenty.
13 crate tests passed, including guard error propagation, early lookup
failure and replacement of a maximum amount before summing. The prior
ring and tree packets cover caller iteration separately. No byte comparison
or masks for this integration, no registration or acceptance gate.
Large sort stability, producer ordering, allocation and unwind paths
remain open. Next trace the copied 24-byte input to 0x3d9d170.
