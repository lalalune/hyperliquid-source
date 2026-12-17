# RE-012 | How does the native IP pool transfer ownership on construction?

Network transport, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus the
[recorded inputs](MANIFEST.sha256). The scope is the complete FDE
`0x47710e0..0x477165a`. This follows the
[profile trace](../RE-012-node115-ip-profile/README.md) and the
[worker comparison](../RE-012-node115-admission-worker/README.md).

## Registration, acquisition and failure

[The replay](proof.py) verifies the input digest, then reads the FDE,
the indirect slots, format descriptors, two source locations, capture
table, empty control group and exception table. The observations below
use virtual addresses. The Rust field names, types and source expressions
are inferred.

* The shift at `0x47710fe` rejects global counts with any of the upper
  three bits set. The failure at `0x4771527` formats the integer at
  `0x459b18` (2⁶¹ − 1). The normal path doubles the count into the
  semaphore word. It stores the other limit unchecked at `0x4771165`.
  That limit is checked by the [vacant entry path](../RE-012-node115-timed-acquire/README.md).
* The call at `0x477127b` passes the cloned name and the location
  `0x6496560` to `0x154c700`. The file and line participate in the
  [lock identity](../RE-001-node115-foundation-lock-order/README.md).
  The [pool](../../../src/net-utils/src/ip_semaphore.rs) now tracks the
  caller through the per-IP constructor and stores the ID directly.
  With the documented path remap the registration location exactly matches
  `net_utils/src/ip_semaphore.rs` at line 28 column 35. The independent
  worker location stays at line 37 column 51. Normal builds retain their
  own source path.
* The acquisition label buffer remains live across the observer call at
  `0x47712ee`, the 608-byte copy to stack +0x140 at `0x477132f` and
  the capture allocation at `0x4771349`. The
  [factory](../../../src/net-utils/src/ip_semaphore/profile.rs) consumes
  the original pool label. After success, the second copy at `0x477137b`
  reads stack +0x3a0. The registry and lock transfer to the space at
  +0x140 before the label buffer is released at `0x4771430`. The pool
  receives its global pointer, registry, lock, closure, two mutexes and
  timing flag. The empty map's entry types and hash algorithm remain open.
* The 84 bytes at `0x34e0a0` match the object exception table without
  masking. Its 12 ranges distinguish the bare registry cleanup at
  `0x47715a8`, the mutex cleanup at `0x477160c` and destruction of the
  lock at `0x47715fe`. Failure of the observer call reaches `0x4771593`.
  Failure in the capture allocation error handler reaches `0x47715bf`,
  frees the moved label if allocated, drops the observer from +0x140 at
  `0x47715e2`, then joins the label cleanup. The global reference is
  decremented at `0x4771635`. The replay checks both double-panic exits.

## Complete comparison and limits

[Records](records.json) contain the target code, exact displacement
offsets, decoded offsets into the [object bytes](rebuilt.hex) and raw
differences. The separate observer build retains the external call through
`0x64e1020` and exposes the constructor's result ABI. It has 1,244 raw
equal bytes and 1,242 of 1,242 equal outside 40 four-byte PC32, PLT32 or
GOTPCREL fields. The second empty-table load has addend 12. All other
addends are −4. Each operand is checked independently, including the
four method references in the callback table. The replay rejects a
redirect at each field and a bit flip at every unmasked byte.

The [earlier binding](observer-first.txt) also produced 1,402 bytes.
Binding the observer before naming the temporary changed 17 stack
displacements, or 34 unmasked bytes. The integrated worker driver emits
1,398 bytes with a direct observer call and no result-pointer move.
Both outputs are retained. The original 1,384-byte negative stays in the
[profile packet](../RE-012-node115-ip-profile/records.json).

Fifteen supporting functions qualify independently. The shared lock
constructor, observer initialization and lock destructor have different
sizes in this build. The observer retains the input scale before the
node configuration adjustment. The Tokio panic path matches the filename
suffix, line and column but its vendor prefix differs. No helper or data
identity beyond the recorded checks, single-build equivalence, full
transport denominator or whole-node identity is claimed. Only the pool
constructor changes the first-party catalogue.

## Offline replay

Run at the repository root with cached dependencies. The comparison
[driver](main.rs) and [build](build.py) use the worker lock. The observer
is compiled unchanged as a position-independent library. The only module
change for the separate build is replacing its path declaration with an
external crate declaration in scratch space. The negative control also
substitutes the earlier binding. No emitted driver is run.

```bash
set -eu
p=research/work-items/RE-012-node115-pool-constructor
w=research/work-items/RE-012-node115-admission-worker
t=research/work-items/RE-012-node115-timed-acquire
out="$PWD/$(mktemp -d work/pool-115.XXXXXX)"
(
    export RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils"
    export CARGO_TARGET_DIR="$out/main"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$w/Cargo.toml" \
        --config profile.release.package.ip-admission.codegen-units=15 \
        --bin ip-admission --message-format=json > "$out/build.json"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$w/Cargo.toml" \
        --config profile.release.package.ip-admission.codegen-units=3 --bin slot
    export CARGO_TARGET_DIR="$out/timed"
    cargo +1.95.0 build --offline --locked --release --manifest-path "$t/Cargo.toml" \
        --config profile.release.package.ip-admission.codegen-units=15 --bin ip-admission
)
python3 -B "$w/proof.py" "$out/main" "$out/timed"
python3 -B "$p/build.py" "$out/build.json" "$out/exact"
python3 -B "$p/build.py" "$out/build.json" "$out/control" --control
python3 -B "$p/proof.py" "$out/exact" "$out/control" "$out/main"
for opts in '' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
    cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

Both recorded runs used separate Cargo caches for build outputs, retaining
hard links to the binary and corresponding objects before reusing each
target directory. The earlier packet manifests now point to their
unchanged source snapshots here. For the prior worker sources use
`pool-before.txt` as `ip_semaphore.rs` and copy `profile-before.txt`,
`lock-tests-before.txt` and `tests-before.txt` to `profile.rs`,
`lock_tests.rs` and `tests.rs` under `ip_semaphore/` in an isolated tree.
For earlier timing and profile replays use those packets' own overrides.

## Evidence

- Change types: non-ui.
- Proof of change: [Whole function and two negative controls](records.json).
- Test results: [Offline log excerpts](validation.txt) include both comparison runs, regression replays and synthetic Rust tests.
- Runtime logs: The [ownership test](../../../src/net-utils/src/ip_semaphore/lock_tests.rs) clears the original name, checks a maximum global and unchecked local count, drops the pool and inspects the independently owned computation label. The earlier [repository-wide test](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files. No captured execution, public networking, secrets, chain action, hosted CI or container run.
