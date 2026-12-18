# RE-001 #3906 · Production periodic monitor, bounded near match

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis and offline Rust compilation only. The captured node was
not executed. No acceptance gate changes and no byte-window registration.

## Finding and limitation

`production.rs::periodic` retains the target-established behavior: spawn the
check before the first delay, explicitly drop (detach) the `JoinHandle`, wait
600 seconds, and release the completed wait before the next spawn. The task
table at `0x64012e8` selects outer poll `0x15d5b00`, whose authenticated FDE is
`0x15d5b00..0x15d5cae` (430 bytes).

The earlier [compiler record](../RE-001-node115-foundation-production/records.json)
and [two build logs](../RE-001-node115-foundation-production/validation.txt)
give **469 bytes** for the outer poll. The 476-byte figure in the earlier
prose was incorrect. The new outer body is identical to all 469 earlier bytes.
The timer probe returning an `async move` block changes the inner timer from
953 to **955 bytes** at `0x15d5cb0`. The wait future's 126-byte drop glue at `0x15df2a0` also matches.
The timer and drop glue are already registered by earlier timer packets; this
packet does not duplicate them.

**The outer poll remains unmatched and unregistered.** It has 469 source bytes
versus 430 target bytes. The candidate places the wait-poll block before the
spawn block, uses `rsp+0x18` for the spawn result where the target uses `rsp`,
and emits additional cleanup/resume blocks. A same-position prefix diagnostic
has 314 differing non-relocation bytes; it is not an alignment or equivalence
claim. The real check callback and original caller ownership also remain
unknown.

## Evidence

`records.json` binds each candidate to its complete target FDE, source and
target hashes, raw target bytes and object relocations. The two equal-extent
windows also record PC-relative target references. `bodies.bin` contains the
469-byte outer poll, 955-byte timer and
126-byte drop glue in that order. Only four-byte PC32/PLT32/GOTPCREL fields
are masked for the two equal-extent comparisons. Their non-relocation matches
are 847/847 and 102/102 bytes respectively. The outer extent mismatch is
reported separately and never passed to the equal-extent comparator.

Setting `MONITOR_SPAWN_STATEMENT=1` removes only the explicit `drop`. With the
same remapped source and dependency directories, all three selected objects
and bodies are identical to the retained candidate. Thus the source spelling
is not uniquely established, although both forms detach the handle. This
control does not improve or qualify the outer poll.

The outer LSDA cannot be qualified while its body extent and cleanup graph
differ. Target references are recorded for review; no new linked destination
or source-location ownership is claimed.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0 and the locked
offline dependencies from the occurrences and supervision packets. Run in
fresh directories. A rebuild of the submitted packet at f3042e8257 initially
failed with `packet drift` on compiler-generated Rust symbol hashes and
anonymous section names. With the dependencies below, two standard builds and
one statement control agreed, including every generated symbol. The retained
symbol names come from those builds. All 1,550 object bytes, 57 relocation
positions, kinds, addends and target references are unchanged. The replay
continues to compare the complete records. Neither build nor replay executes
the captured node.

```sh
p=research/work-items/RE-001-node115-foundation-periodic-monitor
export CARGO_BUILD_JOBS=3
root=$(mktemp -d "$PWD/work/periodic-XXXXXX")
CARGO_TARGET_DIR="$root/deps" cargo +1.95.0 build --offline --locked --release --lib \
    --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
deps="$root/deps/release/deps"
for d in a b; do
    w=$root/$d
    CARGO_TARGET_DIR="$w/target" cargo +1.95.0 build --offline --locked --release \
        --manifest-path research/work-items/RE-001-node115-foundation-supervision/Cargo.toml
    bash "$p/build.sh" "$w/out" "$deps" "$w/target/release/deps"
done
MONITOR_SPAWN_STATEMENT=1 bash "$p/build.sh" "$root/stmt" "$deps" "$root/b/target/release/deps"
python3 -B "$p/replay.py" "$root/a/out" "$root/b/out" "$root/stmt"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_periodic_monitor_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The checked-in evidence is the negative result. Do not register
`0x15d5b00..0x15d5cae` until a complete 430-byte body matches outside recorded
relocation fields and its destinations and LSDA are validated. New code is
MIT; dependencies retain their upstream licenses.
