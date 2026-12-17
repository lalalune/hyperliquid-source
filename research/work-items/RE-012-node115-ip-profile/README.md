# RE-012 | What does the IP semaphore's profiling state own?

Transport, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[post-unlock trace](../RE-012-node115-admission-diagnostics/README.md)
and [registry comparison](../RE-012-node115-ip-prune/README.md).
The changed [pool](../../../src/net-utils/src/ip_semaphore.rs),
[profile](../../../src/net-utils/src/ip_semaphore/profile.rs) and
[initial observer](../../../src/net-utils/src/ip_semaphore/observer.rs)
use existing dependencies. Only the native permit feature has this timing state.

## Constructor and use

[Replay](proof.py) checks the captured file before selecting FDEs and reading
the call sites, templates, indirect slots and table in [records](records.json).
Addresses below are virtual. Rust names and field groupings are inferred.

* The two limits precede the borrowed name in `0x47710e0`. The constructor
  allocates the global semaphore and initializes the registry before
  formatting the name with `_ip_semaphore` at `0x43be6f`. It registers a
  clone with the lock at `0x477127b`. The 40-byte lock starts at pool +0x50.
  The public Rust handle keeps a separately borrowable label outside the
  native pool. Its allocation and the source location of the rebuilt lock
  are specific to this API.
* At `0x47712b4` the String formatter and template `0x438af2` assemble
  `profiled_mutex/{name}/acquire_all`. At `0x47712ee` mode is zero and
  the primary input at `0x4592b0` is 1.0. Slot `0x64e1020` resolves to
  `0x1548bb0`. The subsequent stores set tag one at +0, 0.8 at +8 and
  one at +0x25c in its result. This corrects the earlier interpretation
  of 0.8 as a utilization warning. No ratio comparison occurs here.
  The legacy public constant retains its spelling for compatibility.
* The allocation at `0x4771349` holds the three words of the original String.
  The pointer and table go to +0x78 and +0x80. Table `0x6496578` supplies
  drop, size 24, alignment 8, consuming shim, and two references to the same
  callback. At `0x476ff00` the consuming shim passes the moved argument to
  `0x4771660`, then frees the capture on either exit. The callback uses two
  String formatters and `0x44c834` to build
  `profiled_mutex/{name}/compute/{action}`. Its constructor call has the
  same mode and primary input. It sets the secondary value to 0.5 and
  enables the same weight. Its cleanup handles both the label and the
  owned action. Repeated invocation is tested separately from admission.
* At `0x47714b1` the lock byte at +0x88 is cleared. The 615-byte copy
  starts at +0x89 and covers the aligned 608-byte observer at +0x90.
  The next lock byte at +0x2f0 precedes an empty four-word table at
  +0x2f8. Its relocated first word points to 16 bytes of FF at
  `0x450150`. The source uses a site key, observer value and zero-sized
  hash builder. Their exact types and hash algorithm are unresolved.
  No entry is created on the observed path.
* The last byte set at `0x477150a` is +0x318. Both paths in `0x4774c50`
  add 0x70 to pool +8 and pass that address to `0x47849c0`. The read at
  `0x4784c27` adds 0x2a0. With both flags set the released mutex is
  followed by a one-in-50 draw. No branch consumes the returned decision.
  The reconstructed timed attempt uses the per-IP base plus 0x310.
  The only changes to its previous 1,289 bytes are at offsets 929 and
  930, moving that load from +0x88. The 23 registry matches and both
  other negative bodies reproduce in full.

The observer's two UTC reads, ring, vector, count pairs, window and daily
origins follow the [shared record body](../RE-001-node115-foundation-observer/README.md).
The two output streams are absent. The destructor in this build matches
`0x4770650`, including calls on both optional streams. The weight flag
at `0x15475b1` selects a multiplier of 50 when a measurement is recorded
elsewhere. The constructor at `0x1548cc2` multiplies the primary input by
a [configuration-dependent factor](../RE-012-node115-lz4-timing/README.md).
The reconstructed IP observer keeps the input before this multiplication.
It does not load node settings, write samples, open streams or claim
full constructor or aggregation equivalence.

## Whole-function comparisons

[Source bytes](rebuilt.hex) are in decoded-offset order. Each comparison
uses the entire target FDE and a complete compiler STT_FUNC section.
The admission build uses Rust 1.95.0, ThinLTO, 15 driver units, overflow checks
and jemalloc. [The second root](factory.rs) compiles the same profile with
the typed observer compiled as an independent library. It retains the
indirect call through the GOT. The integrated version has a direct call
and measures 238 bytes. Both tables agree on argument ownership and all
four method slots. The integrated and separate drop and consuming adapters
are byte-identical to one another.

| FDE | Owner | Target and source bytes | Equal raw | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x4771660 computation factory, separate compilation | transport | 239 | 199 | 199/199 |
| 0x1562120 draw shared with LZ4 | first-party shared | 469 | 405 | 405/405 |
| 0x476fee0 consuming adapter | core | 99 | 85 | 83/83 |
| 0x4770550 captured label drop | core | 21 | 17 | 17/17 |
| 0x4770730 bare registry drop | core | 109 | 89 | 89/89 |
| 0x47702e0 mutex registry drop | core | 112 | 93 | 92/92 |

The catalogue now supports the sampler's three R_X86_64_TPOFF32 operands.
They refer to the same thread RNG key at FS −0x4a8 with addends 8, 0 and 0.
The source and target bytes exactly reproduce the earlier saved sampler.
Only four-byte PC32, PLT32, GOTPCREL and checked TPOFF32 fields are masked.
All other instruction bytes must match. Six new matches cover 1,049 bytes,
including 708 first-party bytes. Zero complete bodies match raw.
Three earlier comparisons, including both formatters in the integrated build,
receive no additional credit.

The 1,402-byte constructor now rebuilds at 1,384 bytes, previously 902.
The 825-byte timed attempt remains 1,289. The shared constructor rebuilds
at 446 versus 909. The separate object's String adapter has three differing
unmasked bytes at 2, 5 and 9 and calls a different formatting helper.
These negatives are retained alongside the integrated callback mismatch.
The comparisons leave compiler partitioning, nested callees, data layout
outside the inspected fields, linking and full transport identity open.

## Offline replay

After the [timed acquisition change](../RE-012-node115-timed-acquire/README.md#prior-builds),
use its isolated replay with [the original pool](ip-profile.txt) and
[profile](profile.txt) for the comparisons below.

Run from the checkout with the locked dependencies cached. The driver
is compiled only. Python 3.14 and GNU objdump 2.47 were used for static
inspection. The verifier also compiles the separate root using only
the dependency paths in that build's Cargo output.

```bash
prefix=research/work-items/RE-012-node115
p=$prefix-ip-profile
for name in a b; do
  out="$PWD/work/profile-$name"
  mkdir -p "$out"
  CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --config profile.release.package.ip-admission.codegen-units=15 \
    --manifest-path "$prefix-ip-admission/Cargo.toml" --offline --locked \
    --release --bin ip-admission --message-format=json -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils > "$out/messages.json"
  python3 -B "$p/proof.py" "$out" "$out/messages.json"
done
for opts in '' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$p" && sha256sum -c --quiet MANIFEST.sha256)
```

For the historical [diagnostics](../RE-012-node115-admission-diagnostics/README.md)
and prune replay, follow the [isolated build](../RE-012-node115-lz4-timing/README.md#prior-builds).
Exclude both `node115-base` and `net-utils` in its symlink loop. Create
`$tree/src/net-utils/src` and copy [the previous input](ip-before-profile.txt)
there as `ip_semaphore.rs`. The old verifier pins the previous flag offset.

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) include the failing old layout, 45 default tests, 53 native-permit tests, 104 reporting tests and 147 all-feature tests each in debug and release. The [earlier repository-wide run](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates the profile change.
- Proof of change: Both builds reject 1,028 unmasked instruction mutations and 51 redirected operands across the six comparisons and three cross-checks. The earlier registry replay additionally rejects 15,731 mutations and 232 redirects.
- Runtime logs: [Synthetic tests and offline comparisons](validation.txt) cover a date change between clock reads, empty, non-ASCII and embedded-NUL actions, repeated invocation and failed per-IP admission. No captured execution, public networking, credentials or chain operations.
