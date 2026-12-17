# RE-012 | What survives the worker check during IP admission?

Component `transport`, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with the
[recorded inputs](MANIFEST.sha256). This follows the global permit in
`0x4770f40` through the worker diagnostic at `0x4774c50` to both calls
to [timed admission](../RE-012-node115-timed-acquire/README.md).
The [transport change](../../../src/net-utils/src/ip_semaphore.rs)
uses the shared [worker scope](../RE-001-node115-foundation-lock-worker/README.md)
and keeps the acquisition request borrowed for the duration of the operation.

## Evidence for the lifetime change

[The replay](proof.py) checks the file digest before reading whole FDEs,
call instructions, LSDA entries, TLS references, source locations, strings
and indirect destinations. The [earlier evidence](../RE-012-node115-admission-diagnostics/README.md)
establishes the guard, worker and stack identities. Names for Rust variables
and types are inferred. Addresses below are ELF virtual addresses.

1. The call at `0x4770fe7` follows a clear skip flag. Both the native location
   at `0x6496548` and the remapped rebuild name `net_utils/src/ip_semaphore.rs`
   at line 37 column 51. The disabled branch at `0x4774c6c` skips tracking and
   the worker check. The constructor starts with detection disabled.
2. On the enabled path `0x4774caf` obtains a single guard through `0x476a390`.
   The wrapper stores RAX at stack +0x28. No diagnostic vector crosses this
   call. The old inspection callback retained the vector until after the
   local attempt. Ordinary worker scopes now dispose of it on return from
   the stack entry. The same guard covers both worker checking and admission.
3. At `0x4774cb9` a set skip flag bypasses the worker slot. Otherwise the
   test at `0x4774cc2` reads FS −0x488. A non-null worker causes a second
   stack access through `0x64965f8`, with stack snapshot `0x476a290` and
   accessor `0x4774fa0`. The pop and accessor use FS −0x1180. The snapshot
   precedes the clock and the external-site occurrence check. The
   power-of-two report uses the 29-byte worker message and 58-byte format
   descriptor. A nonempty snapshot allocation is freed before the attempt.
4. The tracked operation at `0x4774e09` reaches `0x47849c0` and releases
   its guard via `0x4787f20` at `0x4774e1b`. Failure in that operation or
   while copying the stack reaches `0x4774e90`. Failures in the clock,
   occurrence check or printing first clean up the snapshot at `0x4774e71`.
   The cleanup pop at `0x4774e98` shares the normal pop target. The bypass
   call at `0x4774e4f` has no local guard cleanup. Unwind to the global
   caller reaches the permit drop at `0x47710c6`. The replay checks 16
   protected call sites including stack entry and double-panic paths.

## Comparison

The [complete bodies](rebuilt.hex) follow the decoded byte offsets in
[records.json](records.json). Rust 1.95.0 with ThinLTO, overflow checks,
jemalloc and the shared lock implementation produces a 603-byte STT_FUNC
for the transport-specific scope. Its direct caller also matches all
409 bytes outside the caller's fields. The wrapper has 520 raw equal
bytes and 512 of 512 equal outside fields. The 91 excluded bytes are
21 four-byte PC32, PLT32 or GOTPCREL fields and one seven-byte GOTTPOFF
initial-exec to local-exec relaxation. The worker key is an eight-byte
Rayon TLS symbol. All 22 destinations are checked separately.
Only this 603-byte first-party wrapper is new to the catalogue.

The old 103-byte wrapper delegated to two other functions. Retaining
the new wrapper out of line left a five-byte jump between the caller
and the worker scope. Always inlining it left differences in the caller.
Allowing normal inlining and borrowing the request reproduced the direct
call and both bodies. Forcing the request by value instead moved the
site load in both branches. No instructions are reordered in the comparison.

Twelve supporting bodies qualify separately. Three callees remain different
in the worker build. Stack entry is 1,500 bytes against 1,501 with a direct
growth call in place of the indirect call at `0x476a65c`. The occurrence
counter is 781 against 677. The timed operation is 824 against 825 and
has direct cadence and draw calls. Those comparisons retain their entire
raw outputs. The timed library build gives a 605-byte worker scope and a
454-byte insertion. The smaller insertion driver reaches a 299-byte ring
helper against 300. These three variants are also retained.

With the changed source, the original three-unit timing driver stopped
inlining B-tree insertion. The independent [slot root](src/bin/slot.rs)
recovers exactly the previously qualified 740-byte helper. The other five
timed records reproduce in the 15-unit library build along with the 23
earlier registry records. The separate slot root changes a nested ring
call as recorded above. No duplicate credit, single-build identity, exact
compiler partition, linker layout or complete transport coverage is inferred.

## Offline replay

Use cached dependencies from the checkout root. These binaries are built
only. The integration test creates a one-worker Rayon pool in an isolated
test process. No captured node, public network, keys or chain operations
are involved.

```bash
p=research/work-items/RE-012-node115-admission-worker
t=research/work-items/RE-012-node115-timed-acquire
for name in a b; do
  out="$PWD/work/ip-worker-$name"
  (
    export RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils"
    for pair in ip-admission:15 slot:3; do
      CARGO_TARGET_DIR="$out/main" cargo +1.95.0 build \
        --config profile.release.package.ip-admission.codegen-units=${pair#*:} \
        --manifest-path "$p/Cargo.toml" --offline --locked --release --bin "${pair%:*}"
    done
    CARGO_TARGET_DIR="$out/time" cargo +1.95.0 build \
      --config profile.release.package.ip-admission.codegen-units=15 \
      --manifest-path "$t/Cargo.toml" --offline --locked --release --bin ip-admission
  )
  python3 -B "$p/proof.py" "$out/main" "$out/time"
done
for opts in '' '--features tokio-permits' '--features tcp-reports' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```

The recorded runs used hard links to retain the linked binary names
and corresponding compiler objects between builds in each target directory.

## Earlier timing comparison

The earlier [timing driver](../RE-012-node115-timed-acquire/README.md)
pins the initial partition including the then-current slot's nested calls.
Use its archived source and test file for that exact replay. The
15-unit and three-unit builds use the same comparison options as above.

```bash
t=research/work-items/RE-012-node115-timed-acquire
tree=$(mktemp -d work/old-admission.XXXXXX)
mkdir -p "$tree/research/work-items" "$tree/src/net-utils/src"
for crate in "$PWD"/src/*; do
  if [ "${crate##*/}" != net-utils ]; then ln -s "$crate" "$tree/src/"; fi
done
cp -r "$t" "$tree/research/work-items/"
ip="$tree/src/net-utils/src/ip_semaphore"
cp -r src/net-utils/src/ip_semaphore "$ip"
cp "$t/ip-before-worker.txt" "$ip.rs"
cp "$t/lock-tests-before-worker.txt" "$ip/lock_tests.rs"
for units in 15 3; do
  (cd "$tree" && CARGO_TARGET_DIR="$PWD/$units" \
    RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils" \
    cargo +1.95.0 build --config profile.release.package.ip-admission.codegen-units=$units \
      --manifest-path "$t/Cargo.toml" --offline --locked --release --bin ip-admission)
done
python3 -B "$t/proof.py" "$tree/15" "$tree/3"
```

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) covers 47 default, 58 native permit, 106 reporting and 152 all-feature tests each in debug and release. The [earlier repository run](../RE-012-node115-admission-diagnostics/validation.txt) failed in 79 of 1,793 files and predates these changes.
- Proof of change: Both builds reject 512 unmasked mutations, 22 redirected operands and three TLS instruction changes. The [test](../../../src/net-utils/src/ip_semaphore/lock_tests.rs) covers success, local rejection with global refund, global rejection, stack restoration and report suppression.
- Runtime logs: [Three captured test warnings](validation.txt) show the outer and IP locks at counts 1, 2 and 4. Only tests force the tracked branch. No claim is made about deployment settings.
