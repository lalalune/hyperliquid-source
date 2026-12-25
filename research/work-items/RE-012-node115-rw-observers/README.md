# RE-012 | What does each side of a profiled read/write lock own?

Network transport, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` plus the files
in [the manifest](MANIFEST.sha256). Addresses below are ELF virtual
addresses. The captured executable was only read statically. The
[previous parameter projection](../RE-012-node115-lock-profiles/README.md)
recovered the labels, thresholds and minute gate. This work reconstructs
ownership of the observers and the post-unlock draw.

## Construction and the action callback

The [recorded input bytes, relocations and exception tables](records.json)
and [rebuilt bodies in hex](rebuilt.hex) come from [the offline verifier](proof.py).
The two calls from the [slow driver](../RE-008-slow-abci-engine-115/README.md)
through slot `0x64e5c00` at `0x5649b06` and `0x5649b60` pass mode 1 then
0. The first receives copies of the two override maps. The second takes
the originals. At `0x5649bb4..0x5649be2`, two 680-byte copies from
`rsp+0x870` and `rsp+0x150` go to offsets +0x158 and +0x400.

* At `0x47721f0` a borrowed lock name and the mode feed template
  `0x434d59`. The call to `0x1548bb0` at `0x477229a` takes mode zero and
  0.025 seconds. The caller sets byte +0x25c, moves the 608-byte observer,
  frees the formatted label, then installs a secondary of 0.25 seconds
  only on writes. It copies the original lock name for the capture.
* The allocation at `0x47723a8` is 96 bytes with alignment eight. The
  capture holds a String, two optional 32-byte maps at +0x18 and +0x38
  and the mode at +0x58. The acquisition mutex and empty site table
  are initialized at +0x10 and +0x278. The first word of `0x64965a8`
  resolves to sixteen FF bytes at `0x450150`. At `0x4772475` the factory
  publishes the capture and table `0x64965c8`, then writes one at +0x2a0.
  Its layout is shared with the [IP profile](../RE-012-node115-pool-constructor/README.md).
* Table entries +0, +24, +32 and +40 select the capture destructor
  `0x476ff50`, consuming shim `0x476fe80` and twice the same action
  function `0x4772530`. The shim disposes of the capture on either exit.
  At `0x4772584` the action produces `compute_{access}/{action}` before
  applying the lock prefix. Either map can override its own default,
  0.02 seconds for primary and 0.5 on reads or 0.25 on writes for
  secondary. The compact search receives a pointer and length at
  `0x47726dd` and `0x4772869`. It can search both slices of a wrapped
  deque. Tree lookup compares strings in the function itself. The hits
  at `0x4772715` and `0x47728a1` load the selected values. At `0x4772914`
  the action constructs a new observer, sets its secondary and enables
  weighting. Both the temporary key and owned action are released.

[The new factory](../../../src/net-utils/src/rw_lock/profiles.rs) uses
a borrowed str lookup for both representations. Its capture is a Rust
closure. The map key lifetime, empty site's key and hash builder, Rust
type names and crate partition remain inferred. The optional
`profiled-lock` feature owns the two profiles and enables rand 0.8.5.
The existing Rules projection remains usable without a runtime.

## Sampling

The slow driver loads a byte through `0x64e5bf8` at `0x5649864` or
`0x5649895` and stores its nonzero test at +0xb40. The file byte at
`0x64fdc1c` is one. The reconstruction uses this initial value in
`ProfiledRwLock::new`. The explicit `with_thresholds` constructor also
accepts a disabled value. Later global writes remain unverified.

The read and write paths load +0xb40 at `0x4fc0199` and `0x4fcac4d`.
After the unlocks at `0x4fc059b` and `0x4fcae59`, the shared flag and
per-profile flag (+0x6a0 read, +0x3f8 write) gate calls at `0x4fc06a0`
and `0x4fcaf4b` through `0x64e1028` to `0x1562120` with divisor 50.
These callers discard the result. Neither invokes the action closure.
They reach overlap processing and the shared minute counter afterwards.

[The synthetic order probe](order.py) compiles the reconstructed sources
into an offline test program, substituting a draw callback at the three
call sites and adding a private try-write check. It verifies exclusive
access is unavailable inside a callback and available during sampling,
before the minute increment. The draw returns alternating values.
Moving the read draw before dropping its guard fails the check. The
[log](validation.txt) includes enabled, disabled and tracked cases.
The regular tests use the original dependency, independent action maps,
wrapped searches, Unicode, embedded NULs and both per-profile settings.

## Comparison

GNU objdump 2.47 used `-d -Mintel --no-show-raw-insn` over complete
FDEs. The focused build uses rustc 1.95.0, ThinLTO, PIC libraries, a
PIE executable, checked overflow and the locked jemalloc allocator.
It compiles the shared observer as a separate library to preserve the
external constructor edge. The adapter selects the production Access
type, profile and factory, without the rest of the transport entrypoints.
No captured code was linked. The small earlier acquisition projection
was 119 bytes. Its action projection was 725 or 1,194 bytes.

| Function | #115 | Rebuilt | Raw equal | Equal outside fields | Fields | LSDA bytes equal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Acquisition 0x47721f0 | 824 | 824 | 718 | 716 | 27 | 64 |
| Action 0x4772530 | 1,203 | 1,212 | unaligned | unaligned | 22 traced | unaligned |
| Compact search 0x476b250 | 644 | 644 | 624 | 624 | 5 | absent |
| Consuming shim 0x476fe80 | 81 | 81 | 69 | 61 | 5 | 28 |
| Capture drop 0x476ff50 | 209 | 209 | 175 | 173 | 9 | 32 |
| Secondary drop 0x47708f0 | 61 | 61 | 53 | 53 | 2 | absent |

The five equal-length rows have 1,639 raw equal bytes. The verifier
masks only the four displacement bytes of each PC32, PLT32 or GOTPCREL
operand. It checks all 48 destinations, redirects each independently,
and tests all 1,627 unmasked bytes for corruption. The exception tables
have no normalization. The first map's cleanup at `0x47702a0` matches
the same 61-byte rebuilt helper. Only the secondary is registered.
The other supporting bodies are also excluded from new credit.
For the unequal action, target and source operands have independent
offsets. Its 22 bindings agree. No prefix or normalized match is claimed.

The layout control preserves physical offsets using a pointer-first C
layout but changes 73 unmasked instruction bytes. Assigning the acquisition
secondary to reads yields 834 bytes. The shared observer constructor
remains 446 versus 909 bytes because the node's runtime configuration
and reporting integration are incomplete. Action register allocation,
the two distinct native drop targets, full lock layout, site contents,
other callers and module-wide identity remain open. The next comparison
is the two inlined tree searches in the action factory.

The dependency change also blocked the existing minute-counter replay.
At 12 net-utils codegen units the counter shrank to 671 bytes and the
reset operand moved from offset 527 to 523. The verifier requires the
original 675-byte body. Using 16 units in that packet reproduced its
four qualified records unchanged twice. The shorter counter is retained
as a negative variant. The old lockfile, profile setting and earlier
source hashes remain in the before files. The previous verifier and
original negative records are unchanged.

## Offline replay

Use Bash on Linux x86-64 with the pinned compiler and cached dependencies.
The example uses clean output directories for both passes.

```bash
set -eu
mkdir -p work
d=$(mktemp -d "$PWD/work/rw-observers.XXXXXX")
p=research/work-items/RE-012-node115-rw-observers
l=research/work-items/RE-012-node115-lock-profiles
s=research/work-items/RE-012-node115-lz4-timing
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 CARGO_PROFILE_TEST_DEBUG=0
for pass in a b; do
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d/dep-$pass" cargo +1.95.0 build \
        --locked --offline --release --manifest-path "$s/Cargo.toml" \
        --message-format=json > "$d/$pass.json"
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d/lock-$pass" cargo +1.95.0 build \
        --locked --offline --release --manifest-path "$l/Cargo.toml"
    python3 -B "$l/replay.py" "$d/lock-$pass"
    RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d/negative-$pass" cargo +1.95.0 build \
        --locked --offline --release --manifest-path "$l/Cargo.toml" \
        --config profile.release.package.net-utils.codegen-units=10
    python3 -B "$p/build.py" "$d/$pass.json" "$d/exact-$pass"
    for control in layout read; do
        python3 -B "$p/build.py" "$d/$pass.json" "$d/$control-$pass" --control "$control"
    done
    python3 -B "$p/proof.py" "$d/exact-$pass" "$d/layout-$pass" "$d/read-$pass" "$d/negative-$pass"
    python3 -B "$p/order.py" "$d/$pass.json" "$d/order-$pass"
done
export CARGO_TARGET_DIR="$d/tests"
for opts in '' '--features profiled-lock' '--features tokio-permits' '--features tcp-reports' \
    '--features profiled-lock,tcp-reports' '--all-features' '--release --all-features'; do
    cargo +1.95.0 test --manifest-path src/net-utils/Cargo.toml --offline --locked $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

## Rebuild on main (2026-12-19, #3911 blocker fix)

Task: RE-012 #3911 (lane i3911) needed this rebuild after changing
`src/net-utils`. Blocker: since `f7273efdcd` net-utils requires
serde_json `=1.0.152`, while the lz4-timing probe dev-depended on
`=1.0.154`, so `cargo build --locked` of its manifest failed in
dependency resolution and no step of the replay above could run. The
lock-profiles lock also lacked rand 0.8.5, which `profiled-lock` now
enables, so its `--locked` build stopped too. Neither could be fixed with
existing tools: cargo cannot unify two exact pins, and `--locked` refuses
a stale lock. Fix: the lz4-timing dev-dependency moves to the in-repo
copy `src/global-constants/vendor/serde_json-1.0.152` (patch entry, as in
RE-012-i3911-b-write-sampling), and `cargo update --workspace --offline`
refreshed the lock-profiles lock (rand, rand_chacha, rand_core, ppv-lite86,
getrandom, zerocopy from the local registry cache). No download.

Result ([main-rebuild.log](main-rebuild.log), two clean passes,
[main-check.py](main-check.py) runs `proof.py` without its two 12-unit
counter lines): the callers, all seven records with their bindings and
controls, the ten supporting helpers, the unwind comparison, the summary
and the layout (824 B) and read (834 B) controls equal `records.json`.
Still failing, from source drift and not from this fix: the 12-unit
`MinuteCounter::increment` is now 664 B, not 671 B, and the lock-profiles
replay no longer finds its reset operand (675 B expected; already
recorded in `11455fe2b4`); `order.py` no longer compiles its copy of
`ip_semaphore.rs` (`crate::rate_limiter`). `records.json`, `rebuilt.hex`
and the verifier are unchanged.

## Source drift resolved (2026-12-19, #3911)

The three failures above are fixed. Both passes of the
[offline replay](#offline-replay) now complete on main `3e733c7ec3`:
the lock-profiles replay, `proof.py` with every record, variant and
`rebuilt.hex` equal, and `order.py` with its control. See
[main-replay.log](main-replay.log), which is filtered as its header
states. The net-utils test loop still stops at one integration test,
`tests/ip_registry_promotion.rs:17`, under `tokio-permits`,
`--all-features` and `--release --all-features`. Every other test
passes with `--no-fail-fast`. That test expects IPv4 and v4-mapped IPv6
to stay distinct registry keys, and the canonicalization described next
merges them. This note does not change it.

* Counter partition. The 664/671/675-byte counter bodies come from three
  codegen-unit partitions of the same source; see
  [lock-profiles](../RE-012-node115-lock-profiles/README.md#partition-drift-and-14-codegen-units-2026-12-19-3911).
  That packet now builds with 14 units and reproduces its 675-byte record.
  The negative build in the command above now passes 9 units instead of 12.
  Nine units still give the 671-byte variant with the reset call at
  offset 523. 12 units now give 664 bytes. `proof.py` (not main-check.py)
  then reproduces `records.json` and `rebuilt.hex` byte for byte,
  including the 671-byte variant record.
* `order.py`. Since `92ba9612c0` (and `c7c32048cb`), `ip_semaphore.rs`
  calls `crate::rate_limiter::canonical_rate_limit_ip`. The probe now
  copies `rate_limiter.rs` unchanged and declares it next to
  `ip_semaphore` when that reference is present. The read draw still
  happens after the guard is released, and the moved-draw control is
  still rejected.

Those two commits change the per-IP key and the cadence gate without
#115 evidence. This packet does not test either change. They are
recorded here only as the cause of the compile failure.

## Negative build at 10 units (2026-12-23, #3911)

[RE-012-i3911-rate-charge-replay](../RE-012-i3911-rate-charge-replay/README.md) removes
`canonical_rate_limit_ip` from `rate_limiter.rs`, which moves the net-utils partition. With 9
units the counter now has 664 bytes and `proof.py` stops at its `12-unit counter` check. 10 units
give the 671-byte variant with the reset call at offset 523, so the command above passes 10.
`proof.py` and `order.py` then complete with the retained records.
[main-replay.log](main-replay.log) is the December 19 run and still shows 9.
