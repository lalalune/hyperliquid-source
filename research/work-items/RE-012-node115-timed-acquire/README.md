# RE-012 | When does an IP permit become owned?

Network transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the inputs in
[MANIFEST.sha256](MANIFEST.sha256). This follows the [profile](../RE-012-node115-ip-profile/README.md)
and [registry](../RE-012-node115-ip-prune/README.md) along the local admission path.
The [implementation](../../../src/net-utils/src/ip_semaphore.rs) separates
the measured operation from the sampling decision. The flag now belongs
to the [profile](../../../src/net-utils/src/ip_semaphore/profile.rs) at
+0x2a0, still pool +0x318. The [fallback semaphore](../../../src/net-utils/src/ip_semaphore/packed.rs)
has crate visibility to match the helper signature. Only the native permit
configuration is compared with the executable.

## Instructions, ownership and failure

[proof.py](proof.py) reads the authenticated ELF, complete unwind ranges,
LSDA call sites, dynamic relocations, data and compiled object sections.
[records.json](records.json) retains addresses, raw bytes, section-relative
fields and inferred Rust names. The following addresses are virtual.

* At `0x47849f1` the first clock precedes the lock at `0x47849ff`. The second
  clock and subtraction at `0x4784a0f` and `0x4784a38` share landing pad
  `0x4784caf`. That path releases the guard. The UTC read, gate, optional
  prune, map entry and local semaphore calls from `0x4784a99` to `0x4784aee`
  use the separate guard release at `0x4784cd0`. This supports passing
  ownership of the guard into the measured operation.
* The entry operation at `0x476fb90` returns a stored slot on tag 2 before
  reading the limit. On a miss it reads the limit by reference at
  `0x476fbc9`, checks the high three bits and allocates a 56-byte Arc
  with strong and weak counts of one. The permit word is twice the limit.
  Tag 1 reaches the tree arm, including recursive insertion at
  `0x476fc7d` or a 288-byte initial leaf. The ring arm calls `0x476ad70`
  at `0x476fcbe` and checks the index again. An invalid limit on an
  occupied entry leaves its semaphore unchanged. Tests cover both
  representations and the invalid vacant case.
* The permit update at `0x4784b1e` precedes the release at `0x4784b70`.
  The third time read at `0x4784b80` therefore includes unlocking in the
  second interval. Failure here or in the next subtraction reaches
  `0x4784ca0`, dropping only the result via `0x4783760`. With both flags set,
  the one-in-50 draw at `0x4784c35` can unwind to `0x4784c8b`, which drops
  the whole result and two durations through `0x4783880`. The draw's
  returned decision is ignored. Both destructors reach the same permit
  refund and Arc release, with different offsets for the owned result.
  The clock and draw parameters allow deterministic fault injection.
  No test forces the host clock or the actual RNG to fail.

## Whole functions

| Entry | Inferred role | Driver units | Bytes | Equal raw | Equal outside fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x47849c0 | Timed admission | 15 | 825 | 705 | 705/705 |
| 0x476fb90 | Local semaphore | 3 | 740 | 652 | 652/652 |
| 0x4783880 | Tuple drop | 15 | 134 | 111 | 110/110 |
| 0x4783760 | Result drop | 15 | 134 | 110 | 110/110 |
| 0x476ad70 | Ring insertion | 15 | 300 | 268 | 264/264 |
| 0x5bb59d0 | Contended mutex lock | 15 | 1,693 | 1,598 | 1,565/1,565 |

These six FDEs cover 3,826 bytes, including 1,565 first-party bytes.
No whole body equals the unrelocated object raw. The complete Rust STT_FUNC
inputs are stored in [rebuilt.hex](rebuilt.hex) in decoded byte offset order.
Only four-byte PC32, GOTPCREL and PLT32 fields and one 16-byte TLS sequence
are masked. In the slow lock the TLSGD and resolver pair at offsets 44 and
52 relax to a local-exec load with FS offset −0x4d8. The exact target
sequence is pinned separately. The replay checks direct and indirect
destinations, imports, referenced constants, selected location records and
two zero-initialized globals. The ring bounds failure points to
`base/src/l1_map/entry.rs` line 64 column 17 in #115 and
`node115-base/src/l1_map.rs` line 165 column 63 in the rebuild.
This data difference remains. Crate and sysroot path prefixes also differ.
The same 23 earlier registry records and four supporting bodies are
rechecked without adding them again.

## Negative results and limits

The [earlier timed attempt](../RE-012-node115-ip-profile/records.json)
was 1,289 bytes. A shared cleanup reduced it to 819 but lacked the
second-panic path at `0x4784c9a`. Without an independent use of the
semaphore helper LLVM passed the limit by value, leaving a single
unmasked difference at offset 294. The [comparison root](src/lib.rs)
retains its address and exports the shared gate and RNG in this build only.
The [first measurements](initial.json) and [objects](initial.hex)
used `entry.or_insert_with(|| Arc::new(Semaphore::new(*limit)))`.
That rebuilt the slot in 468 bytes. Explicitly matching the entry
and inserting on the vacant arm rebuilt it in 454 bytes with 15 units
or 740 with three. The former calls a separate 366-byte B-tree helper.
The latter includes it. Both paths reach identical 3,418-byte recursive
tree and 300-byte ring insertion bodies. The three-unit build also changes
the 749-byte lookup to 1,380 bytes. The timed body is the same in both.
No single original compiler partition is inferred.

The UTC cadence, UTC clock and permit refund still have extent differences.
The comparison cannot establish all transitive dependencies, data and TLS
layout, linker identity, complete module coverage or the identity gate.
The two new first-party matches replace the previous timed-attempt
negative and resolve the separate local insertion question.

## Offline replay

After the [worker scope change](../RE-012-node115-admission-worker/README.md#earlier-timing-comparison),
use its isolated replay with [the earlier source](ip-before-worker.txt) and
[tests](lock-tests-before-worker.txt) to reproduce both original partitions.
The worker comparison checks the six bodies again with current sources.

Run from the repository root with cached dependencies. Each pair requires
two target directories. The comparison binaries are never executed.

```sh
p=research/work-items/RE-012-node115-timed-acquire
for pass in a b; do
  out="$PWD/work/acquire-$pass"
  for units in 15 3; do
    CARGO_TARGET_DIR="$out/$units" \
      RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils" \
      cargo +1.95.0 build --config profile.release.package.ip-admission.codegen-units=$units \
      --manifest-path "$p/Cargo.toml" --offline --locked --release --bin ip-admission
  done
  python3 -B "$p/proof.py" "$out/15" "$out/3"
done
for opts in '' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

The recorded runs retained separate hard links to each build's binary and
saved codegen objects before reusing the target directory for the other
partition. Rust 1.95.0, ThinLTO, overflow checks, jemalloc and the locked
dependencies are comparison inputs.

## Prior builds

For the preceding profile replay, stage the earlier inputs in an isolated
tree. Then run its offline comparison from that tree. The older diagnostics
and prune inputs are described in the [profile packet](../RE-012-node115-ip-profile/README.md#offline-replay).

```sh
prefix=research/work-items/RE-012-node115
p=$prefix-ip-profile
tree=$(mktemp -d work/pre-acquire.XXXXXX)
mkdir -p "$tree/src/net-utils/src/ip_semaphore" "$tree/research/work-items"
for crate in "$PWD"/src/*; do
  if [ "${crate##*/}" != net-utils ]; then ln -s "$crate" "$tree/src/"; fi
done
for item in ip-admission ip-profile; do
  cp -r "$prefix-$item" "$tree/research/work-items/"
done
for item in registry-keys tcp-stream-polls ip-prune admission-diagnostics; do
  ln -s "$PWD/$prefix-$item" "$tree/research/work-items/"
done
ln -s "$PWD/tools" "$tree/tools"
ip="$tree/src/net-utils/src/ip_semaphore"
cp "$p/ip-profile.txt" "$ip.rs"
cp "$p/profile.txt" "$ip/profile.rs"
cp src/net-utils/src/ip_semaphore/observer.rs "$ip/observer.rs"
out="$PWD/$tree/build"
(cd "$tree" && CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
  --config profile.release.package.ip-admission.codegen-units=15 \
  --manifest-path "$prefix-ip-admission/Cargo.toml" --offline --locked \
  --release --bin ip-admission --message-format=json -- \
  --remap-path-prefix=src/../../../../src/net-utils=net_utils > messages.json)
python3 -B "$tree/$p/proof.py" "$out" "$tree/messages.json"
```

The [LZ4 replay](../RE-012-node115-lz4-timing/proof.py) initially stopped
at the moved shared sampler symbol. Both builds had identical raw output
and exactly one changed JSON field. That check now accepts the two exact
module paths for this one symbol, retaining the complete stored comparison
and rejecting other changes. [The log](validation.txt) includes the failure
and the subsequent replays.

## Evidence

- Change types: non-ui
- Test results: [Offline logs](validation.txt) cover 47 default, 57 native permit, 106 reporting and 151 all-feature tests in each of debug and release. The [earlier full repository run](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates this change.
- Proof of change: Two pairs of builds check 30 protected call sites and reject 3,406 unmasked byte mutations, 103 redirected operands and 16 TLS sequence changes per pair.
- Runtime logs: [Synthetic clock and permit tests](../../../src/net-utils/src/ip_semaphore/lock_tests.rs) include rollback, clock failures, a sampler panic, both map representations and release after unwind. Only local tests and static reads were used. No captured execution, public networking, credentials or chain actions.
