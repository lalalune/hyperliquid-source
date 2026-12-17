# RE-012 | What survives a failed NodePort listener bind?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. Scope covers the bind,
retry, sleep and cancellation branches shared by two emitted polls. The
[original implementation](../RE-012-node115-listen-bind/listener-before.txt) is behind
`async-tcp`. [Tests](../RE-012-node115-listen-bind/listener-tests-before.txt)
use synthetic futures and local ephemeral IPv4 loopback sockets. The
[comparison probe](src/main.rs) only needs to compile. The captured ELF was
read statically. No public listener, external connection or captured process
was started.

The probe retains the original source and both locks for replay of these
negative results. See [listener bind](../RE-012-node115-listen-bind/README.md)
for the updated implementation and comparisons.

## Observations in #115

All addresses are ELF VAs. [Records](records.json) preserve complete target
bytes and .eh_frame extents for ten functions, hashes, 36 calls, both pairs of
signed timer dispatch tables, two port tables, six literal records and 16
source coordinates. [Replay](replay.py) reads the pinned image, resolves
relative slots and imported names and checks the operands at the listed PCs.
This is a bounded set of edges. It omits virtual destinations without a proven
receiver. The two copies agree on the following state changes.

* The call at `0x2aebdfb` enters `0x2a64130`. This poll and `0x2b905a0`
  select a little-endian u16 port using the byte at +0x194. The tables at
  `0x607018` and `0x60f8f2` contain 4001, 4002, 4003, 4004, 4005, 3998, 3999.
  At +0x50 in each function, the stores build an IPv4 unspecified address
  with that port. See the [3999 route](../RE-012-tcp-context-port-115/ROUTE-MAP.md)
  for the downstream local port field.
* At `0x2a641aa` the pointer to `NodePort::listen` is followed by a length
  of 16. The adjacent +0x38 value 11 is unresolved. The f64 at +0x40 is
  2.0 in both copies. The attempt count at +0x60 starts at usize::MAX
  (`0x2a6420e`). The cmp/adc at `0x2a64251` and `0x2b906c1` raises zero
  to one. The range cursor at +0x50 starts at zero, bounded by +0x58.
  `0x2a64722` and `0x2b90b84` store the incremented cursor and retain the
  old value at +0x90 for formatting.
* Both binds reach Mio `0x475b3f0`. The socket type is 0x80801. The call at
  `0x475b43e` enables SO_REUSEADDR, `0x475b4cb` binds and `0x475b4dc` listens
  with backlog 128. Failures after allocation save errno before close at
  `0x475b50d`. On successful bind, the polls register the socket through
  `0x5cf2580` and close on registration failure at `0x2a649cf` or
  `0x2b90e31`. See [bind ownership](../RE-012-listener-bind-lifecycle-115/README.md).
* `0x2a64854` and `0x2b90cb6` convert the I/O failure through `0x2a026d0`.
  On the error branch at `0x2a64886`, the error goes to +0xd0. The template
  at `0x4423df` takes description, zero-based index and displayed error.
  The newest formatted string replaces the old one, with a high-bit sentinel
  for absence. Calls at `0x2a646a3` and `0x2b90b05` poll the delay. On
  completion the virtual error drop at `0x2a6470f` or `0x2b90b71` precedes
  the next bound test. Even the last failure passes through the wait.
  Exhaustion combines the last text with templates at `0x444d45` and
  `0x434a4e`, then the outer poll reaches the unwrap failure. The finite
  counts in tests exercise that branch. Neither observed initial bind uses
  a small finite count.
* The delays at `0x2a90a50` and `0x2c7f360` reference `base/src/lu.rs`
  at 63:46, 74:57 and 75:5. Both signs of zero bypass the inner future.
  The unordered comparison continues into conversion. Scaling, range errors
  and the `core/src/time.rs` location are consistent with
  `Duration::from_secs_f64`. The call at `0x2a90c51` resolves through
  `0x64e13a0` to Tokio sleep `0x5cf2150`. Poll at `0x2a90ce1` goes through
  `0x64e0858` to `0x5cf2d30`. Suspension uses state 3 in both tables.
* Cleanup calls `0x2a64a91` and `0x2b90ef3` reach `0x2ab0370` and
  `0x2c96930`. Relative to the cleanup input, +0x7a distinguishes
  operation (3) from wait (4). In wait, the nested tags +0x130 and +0x128
  both equal to 3 lead to a locked reference decrement and timer cleanup
  through `0x2abc7e0` or `0x2ca0790`. The error is then released via its
  vtable at `0x2ab040f` or `0x2c969cf`. A retained string allocation at
  +0x28/+0x30 is released conditionally. Operation cleanup has separate
  nested tags and the word check at +0xe0 before its error destructor.

These observations refine the [retry states](../RE-012-node115-retry-state/README.md)
and the earlier transport inventory. The independent code delegates socket
ownership, the reactor and timing to Tokio. It stores the error through the
wait, releases it on cancellation, and replaces the diagnostic on the next
failure. Its caller supplies the SocketAddr. The earlier synchronous retry
utility does not model this path. The one-second accept delay is a distinct
operation.

## Build and replay

From the repository root on Linux x86-64 with cached locked crates, Python
3.14.10 and rustc 1.95.0, use fresh target directories. The release profiles
use ThinLTO, checked overflow, the default Rust linker and tikv-jemallocator.
The production Tokio pin is 1.52.3. The separate 1.53.1 build tests the
[diagnostic census](../RE-002-node115-rust-vendor-wave6-census/README.md)
lead without changing that pin. Both use Mio 1.2.5 and anyhow 1.0.86.

```sh
set -eu
p=research/work-items/RE-012-node115-listener-retry
w=work/listener-retry-115
for d in first repeat; do
  for v in active tokio153; do
    path="$p"
    if test "$v" = tokio153; then path="$p/$v"; fi
    CARGO_TARGET_DIR="$w/$d-$v" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
      --offline --locked --manifest-path "$path/Cargo.toml" --release --bin listener-retry \
      -- --remap-path-prefix=src/../../../../src/net-utils=net_utils
  done
  python3 -B "$p/replay.py" "$w/$d-active" "$w/$d-tokio153"
done
for options in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $options
done
python3 -B -m unittest discover -s tests -p test_node115_retry_state.py
python3 -B -m unittest discover -s tests -p 'test_*transport*115.py'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Comparison and open questions

[Rebuilt bytes](rebuilt.hex) are concatenated in record order, with offsets
in decoded bytes. [Offline output](validation.txt) includes the negative
controls. Each row uses the complete STT_FUNC and complete target FDE. Only
equal extents receive raw and relocation comparisons. The mask covers exactly
four bytes per recorded PC-relative fixup. The binding checks independently
resolve all seven Mio imports and the String formatter's GOTPCREL transfer
through `0x64df720` to `Formatter::pad` at `0x167fa70`.

| Target | #115 bytes | Active | Tokio 1.53.1 |
| --- | ---: | ---: | ---: |
| Listener polls | 2727 / 2722 | 1947 | 1999 |
| Delay polls | 955 / 955 | 889 | 956 |
| Retry drops | 292 / 287 | 204 | 279 |
| Timer entry drops | 136 / 136 | fused or absent | 210 |
| Mio bind | 305 | 277 raw, 277/277 unmasked | same |
| String Display | 20 | 16 raw, 16/16 unmasked | same |
| Sleep creation | 409 | 413 | 409, 4 unmasked differences |
| Sleep poll | 703 | 319 | 914 |
| Registration | 201 | 201, 2 unmasked differences | 201, 1 unmasked difference |

The listener comparison has a boundary difference. The source takes an
address directly and calls Tokio bind_addr out of line. The target performs
port projection and includes the bind logic. A separate exploratory build
with an extra borrowed seconds temporary and an early zero return yielded
953 bytes for the delay, with different unwind branches. That version was
discarded. The two qualified helpers are dependencies. Mio bind already has
a registry entry. No prefix, duplicate comparison or first-party success is
counted from this packet. Cancellation layout, unwind behavior, log hooks,
indirect drops, complete data identity and the original build remain open.
No component gate is requested. The next question is how accept errors,
address rejection and successful stream construction reuse these states.
