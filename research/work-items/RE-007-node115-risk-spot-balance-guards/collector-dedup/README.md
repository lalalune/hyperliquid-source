# RE-007 #3916 • Duplicate spot rows before storage selection

Risk on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1b666c8e873b923cd85eaa2c55a6a74fc66b97b3. Independent MIT Rust
in src/node115-risk-spot-balance-guards/src/{lib,collector}.rs.
Previously the guard accepted only prebuilt collections. This adds the
first stage after sorting. The foundation parallel-map packet already
models the general collector. Here the risk row implementation is tested
directly against the actual callee, catalogued as a heartbeat FDE twin.

## Reproduce

From the root with Python 3, Capstone, GNU binutils and rustc as logged,
using the existing lockfile. Only reconstructed code runs natively.

    p=research/work-items/RE-007-node115-risk-spot-balance-guards/collector-dedup
    python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    cargo test --release --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml

## Observation and comparison

ELF VA calls 0x3bf467e to 0x3c6ddd0 and 0x3c6de47 to 0x3d9b8d0.
offline.log records the full leaf FDE ending at 0x3d9ba35, no calls or
data relocations. The first scan compares 16+4 bytes and advances 40.
At 0x3d9b92c the first duplicate replaces its predecessor. Later runs
swap five words at 0x3d9b9d5. Distinct rows compact at 0x3d9b970.
The length store is at 0x3d9ba30. Bytes 20..24 have no assigned meaning.

536/536 output streams by case matched in aggregate including all retained
bytes and lengths. Shared x86_115 interprets the leaf without hooks on
all binary key sequences through length eight, every single key byte
difference, and five larger runs. Keeping the first or ignoring byte 19
each diverged. All 11 existing crate tests passed. Two builds per setting
were reproducible. At opt-level 2 only 99/357 raw bytes agree, with a
different swap sequence. Level 3 produced 317 bytes. No masks, registration
or gate. The original producer order is unknown. Next connect sorted runs
to the length branch and guard, including duplicate crossings at 64.
