# RE-012 | Which lock diagnostics run before per-IP admission?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This covers the lock between the global permit and the per-IP attempt.
It changes `src/net-utils/src/ip_semaphore.rs`, its lock tests and native
feature dependencies. It exposes the existing limited formatter from
`src/node115-base` and reuses its lock graph and occurrence counter.
The original [admission comparison](../RE-012-node115-ip-admission/README.md)
retains its earlier results.

## Conditions and effects

* The constructor at `0x47710e0` formats the supplied name with
  `_ip_semaphore` at `0x43be6f`. The copy and call at `0x477127b` go to
  `0x154c700`, which registers the lock and clears its flag. The captured
  constructor location is `ip_semaphore.rs` line 28 column 35. The rebuilt
  constructor records its own line 88. The three pool initializers are
  checked again, including their names and limits.
* After the global acquisition, `0x4770fbc` selects the lock at pool +80.
  The call at `0x4770fe7` passes a clear skip flag and the location at
  `0x6496548` (line 37 column 51). The check at `0x4774c6c` reads byte
  +32. A disabled lock goes directly to the second acquisition. There is
  no evidence here that the three captured pool owners enable tracking.
  Only tests force the enabled branch.
* The enabled path uses the key at `0x64965f8` and calls `0x476a390`.
  The comparison of serial, creation site and name identifies a recursive
  acquisition. Otherwise the collector at `0x477d230` calls the shared
  observer `0x154b3b0` and retains 224-byte reverse-edge witnesses. The
  stack push at `0x476a666..0x476a698` uses a 56-byte stride. Both paths
  leave the current lock on the stack for the operation. The repeated
  lock skips edge collection. See the
  [shared observer](../RE-001-node115-foundation-lock-order/README.md).
* The branch at `0x4774cb9` skips the worker check for a set flag. The
  next test reads FS −0x488. At `0x5bbbf6c` Rayon requires this pointer
  to be null and installs a worker. The destructor at `0x5bbdf6c` checks
  the same pointer against self and clears it. Both assertion strings and
  `rayon-core/src/registry.rs` locations 704 and 685 column 13 agree with
  the cached 1.12.1 implementation. That is the chosen native dependency.
  The two lines alone cannot identify a unique release. The packed model
  has no Rayon dependency and skips worker detection.
* With a worker present, `0x4774ce1` snapshots the stack first. The clock
  at `0x4774d03` and occurrence counter at `0x4774d13` use the caller site.
  The `Some` arm formats the lock, snapshot and count using the descriptor
  at `0x432670` and writes to stderr via `0x5c9b900`. The literal at
  `0x7e15c1` is **unexpected rayon thread index**, 29 bytes. The odd word
  0x3b is twice the length plus one. The same rule decodes the three
  other labels below. The worker closure produces the same literal,
  encoded length and 58-byte outer descriptor in the rebuilt object.
* The tracked and bypass calls at `0x4774e09` and `0x4774e4f` pass a
  location and a set final flag to `0x47849c0` and keep the first 16 bytes
  of its return. The tracked guard pops through `0x4787f20` on return and
  on unwind. Its FS −0x1180 agrees with the stack accessor `0x4774fa0`.
  Failure of local admission still returns the global permit.

| Occurrence call | Key | Tag | Literal |
|---|---|---:|---|
| 0x476a57a | base/src/lock_id.rs line 95 | 0x31 | lock ordering violations |
| 0x476a785 | base/src/lock_id.rs line 109 | 0x1d | recursive lock |
| 0x4788056 | base/src/lock_id.rs line 103 | 0x17 | bad lock_id |
| 0x4774d13 | forwarded caller | 0x3b | unexpected rayon thread index |

## What the post-unlock call consumes

The final flag at pool +0x318 is initialized to one at `0x477150a`.
The request at `0x4770f9b` captures pool +8. Both wrapper paths add
0x70 to this address for RSI. The check of RSI +0x2a0 at `0x4784c27`
therefore reads that same byte. The other condition is R9b, saved at
`0x47849d1` and tested at `0x4784c18`. Both observed callers pass one.
With either flag clear the call is skipped. With both set, the function
has already released the mutex and recorded the wait and hold durations.

At `0x4784c35` the argument is 50. Slot `0x64e1028` reaches `0x1562120`.
The helper reads two 32-bit words from the thread RNG, including the
split refill case at cursor 63, and tests whether their combined unsigned
value has remainder zero. At `0x1562273` the OR of the draw and divisor
selects the 32-bit fast path only when both upper halves are zero.
The caller copies the stored result and times without testing AL.
Advancing the RNG is observable by later draws even though this particular
call does not emit a measurement. The native permit feature reproduces
that side effect. The packed model does not draw.

A plain usize divisor left an extra zero-divisor panic in a 487-byte
[control](word-divisor.json). Using NonZeroUsize is a reconstruction
choice consistent with the positive operand and absence of that panic.
The standalone control used the same release settings, rand 0.8.5 and
jemalloc, with `rand::random::<usize>() % ratio == 0` retained through
a function pointer. The integrated helper uses the nonzero divisor
and keeps its entry visible to the comparison in the same way.

The full 469-byte FDE has 405 equal raw bytes. All differences are
inside 16 four-byte relocation fields. Three R_X86_64_TPOFF32 fields
at offsets 16, 39 and 396 resolve to the same thread RNG key at
FS −0x4a8 with addends 8, 0 and 0. The other 13 fields bind the fork
counter, refill, reseed, TLS, cleanup and error references. The sampler
record retains these exact values and raw bodies separately. The shared
catalogue does not accept TPOFF32, so the 469 bytes receive no credit.
The RNG's Rc release at `0x5bb99c0` is checked independently. No seed,
generated sequence or live measurement is inferred.

## Complete function comparisons

[check.py](check.py) checks the pinned ELF and resolves Rust object
references before removing compiler suffixes from the display names.
[records.json](records.json) retains target bytes, call edges, TLS sites,
table slots, comparison metrics and raw differences. [rebuilt.hex](rebuilt.hex)
contains complete STT_FUNC bodies in record order, followed by two
outlined functions. Only the four-byte PC32, PLT32 and GOTPCREL fields
from the corresponding object sections are excluded. All addends are −4
on matched bodies. A redirected operand can survive this mask and must
also satisfy the decoded address, literal, slot or call checks.

| FDE start | Purpose | Bytes | Raw equal |
|---|---|---:|---:|
| 0x4769f70 | Limited format arguments | 120 | 100 |
| 0x476a0f0 | Limited lock identity | 120 | 102 |
| 0x476a170 | Limited stack | 120 | 101 |
| 0x4769ff0 | Limited violation list | 120 | 101 |
| 0x476a070 | Limited optional row | 120 | 101 |
| 0x4767320 | Writer character method | 251 | 251 |
| 0x4767420 | Writer format method | 19 | 11 |
| 0x477d230 | Collect violations | 525 | 491 |
| 0x47733b0 | Boolean formatting | 53 | 37 |
| 0x477c270 | Stack formatting | 205 | 189 |
| 0x477c340 | Violation formatting | 211 | 195 |
| 0x477dd40 | Optional row formatting | 344 | 308 |
| 0x5bb99c0 | Thread RNG Rc release | 29 | 26 |
| 0x4770f40 | Previously counted global acquisition | 409 | 363 |
| 0x47707a0 | Previously counted owned permit drop | 129 | 105 |

The four limited debug bodies have identical instructions after masking.
Their outer call sites and inner references distinguish them. The shared
writer table is at `0x6496410`. The two list tables select `0x4773140`
and `0x4773220`. The fifth adapter binds the worker's formatting arguments.
The other three label callers in the rebuilt shared lock code use string
references, so this adapter does not prove those callers equal.

The catalogue adds 600 first-party bytes and 1,637 sysroot bytes to the
shared foundation component. The acquisition and drop source hashes agree
with the previous packet. The UTC gate still has the same 353-byte rebuild.
Transport remains at 58 first-party windows and 14,775 relocation-qualified
bytes. No milestone changes. The following pairs retain their negative
results without alignment, padding or summing helpers.

| Start | Target | Previous rebuild | Current rebuild |
|---|---:|---:|---:|
| 0x47710e0 constructor | 1,402 | 689 | 902 |
| 0x4774c50 wrapper | 603 | 549 | 103 |
| 0x47849c0 timed attempt | 825 | 1,952 | 1,289 |
| 0x476c260 prune | 851 | 682 | 682 |
| 0x154ce40 UTC gate | 416 | 353 | 353 |
| 0x4787f20 guard pop | 515 | — | 463 |
| 0x476a390 stack entry | 1,501 | — | 453 |

The rebuilt wrapper delegates to a 990-byte tracking implementation and
a 418-byte worker closure. The split also moves work out of the stack
entry. The final two rows are context for shared callees. They carry no
credit. Exact inlining, constructor layout, sampler TLS identity, remaining
callees, relocation identity and whole-ELF equivalence are open.

## Reproduce

At the repository root with Rust 1.95.0 (59807616e, LLVM 22.1.2), Python
3.14.10 and cached dependencies, use the locked ThinLTO admission crate
with overflow checks, unwind and jemalloc. The probe is compiled only.
Inspection used GNU objdump 2.47 with `-d -Mintel --no-show-raw-insn`
bounded to the FDE extents retained in the records. No time limit or
sampling was applied to the selected functions.

```bash
p=research/work-items/RE-012-node115-ip-admission
gate=research/work-items/RE-012-node115-admission-diagnostics
for d in work/transport115/a work/transport115/admit-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils
  python3 -B "$gate/check.py" "$d"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml \
  --features tokio-permits --lib ip_semaphore::lock_tests -- --nocapture --test-threads=1
```

## Earlier admission builds

Replay each old implementation in isolation. The archived main, manifest and
lock predate Rayon and the random draw. Both use the same source remap. This keeps the current
checkout intact and reproduces the earlier UTC control, including the
known change of the timed attempt from 1,973 to 1,952 bytes.

```bash
p=research/work-items/RE-012-node115-ip-admission
u=research/work-items/RE-012-node115-utc-cadence
mkdir -p work
tree=$(mktemp -d work/previous-admission.XXXXXX)
mkdir -p "$tree/src/net-utils/src" "$tree/research/work-items"
for dep in "$PWD"/src/*; do
  if [ "${dep##*/}" != net-utils ]; then ln -s "$dep" "$tree/src/"; fi
done
cp -r "$p" "$tree/research/work-items/"
cp "$p/prior.toml" "$tree/$p/Cargo.toml"
cp "$p/prior.lock" "$tree/$p/Cargo.lock"
cp "$p/prior-main.txt" "$tree/$p/src/main.rs"
for version in cadence earlier; do
  if [ "$version" = cadence ]; then
    cp "$u/ip-semaphore-before-tracking.txt" "$tree/src/net-utils/src/ip_semaphore.rs"
    args=()
  else
    cp "$p/ip-semaphore-before-utc.txt" "$tree/src/net-utils/src/ip_semaphore.rs"
    args=(--earlier)
  fi
  CARGO_TARGET_DIR="$tree/out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
    --manifest-path "$tree/$p/Cargo.toml" --offline --locked --release --bin ip-admission -- \
    --remap-path-prefix=src/../../../../src/net-utils=net_utils
  python3 -B "$u/check.py" "$tree/out" "${args[@]}"
done
```

The [intermediate records](before-sampling.json) and
[object bodies](before-sampling.hex) preserve the lock-only build before
the draw was restored. The constructor, timed attempt and prune changed
size. All 14 previously matched bodies in that build have identical
rebuilt hashes in the final comparison. The final prune also reproduces
the original admission packet's 682-byte mismatch.

## Evidence

- Change types: non-ui
- Test results: [Offline excerpts](validation.txt) include five focused lock and draw tests, 43 default transport tests, 92 all-feature tests each in debug and release, 13 base tests and 263 focused Python tests. The full repository run across the changing tree failed in 79 of 1,793 files. The excerpts list all failed files. The final verification, catalogue check and inventory reproduction passed.
- Proof of change: Two target directories reproduce 15 complete function comparisons, including the two original admission bodies. All 2,471 bytes outside approved relocation fields agree. The verifier rejects 2,471 instruction mutations and 58 redirected operands in addition to the original admission controls. Seven differently sized functions remain in this comparison.
- Runtime logs: [Synthetic local tests and static replays](validation.txt) include the enabled Rayon warning, reverse-order witness, recursion, unwind refund and post-unlock sampling controls. The capture was never executed. No public networking, live credentials or chain operations were used.
