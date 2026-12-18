# RE-012 | What must the listener retain across a failed bind?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. Scope covers
the transport bind retry and cancellation, NodePort address selection
and the two nested shared timer futures. All VAs are from the authenticated
ELF. Analysis used static reads, .eh_frame extents and GNU objdump 2.47
in Intel syntax. No captured process was run.

## Observed control flow

[Replay](proof.py) checks the [earlier bind trace](../RE-012-node115-listener-retry/README.md)
including its 36 calls against the ELF. It adds 21 calls and a third
listener inside `0x5a5e290..0x5a60a43`. The signed entries at `0x9394e8`
select seven mov instructions with values 4001, 4002, 4003, 4004, 4005,
3998 and 3999. Each reaches the IPv4 wildcard stores at `0x5a5e3ef`.
The two standalone polls select the same values from u16 tables.

| Event | Standalone A | Standalone B | Inlined |
| --- | --- | --- | --- |
| Read shared status | 0x2a64194 | 0x2b90604 | 0x5a5e409 |
| Load initializer cell | 0x2a6446d | 0x2b908dd | 0x5a5e977 |
| Call once slow path | 0x2a6449f | 0x2b9090f | 0x5a5e9b8 |
| Load NodePort::listen | 0x2a641aa | 0x2b9061a | 0x5a5e42c |
| Poll retry delay | 0x2a646a3 | 0x2b90b05 | 0x5a5edb5 |
| Cancel retry | 0x2a64a91 | 0x2b90ef3 | 0x5a5f24a |

All three check `0x64f01d8` and take the nonzero branch to the same
cell at `0x64f01c0`, whose relative pointer is `0x1568de0`. This is the
[argument cache](../../../src/node115-base/src/build_mode.rs) also used
on the [greeting path](../RE-012-node115-async-greeting/README.md).
The descriptor holds the borrowed address, the 16-byte description,
an unexplained word 11 and 2.0 seconds. The active path separately sets
the attempt budget to usize::MAX. On success the two moves at `0x2a649f1`
and `0x2b90e53` select the port from the requested address by family.
The accept side reads the retained port at listener +0x20.

At `0x2c96930` and `0x5a4b7b0`, state +0x7a equal to 3 distinguishes
a suspended operation. Tags +0x108, +0x100 and +0xe0 guard the I/O error
at +0xe8. State 4 guards the delay. Both tags +0x130 and +0x128 must
be 3 for cleanup of the scheduler handle and timer. The path clears
+0x78 before dropping the error at +0x80 through its first vtable slot.
It tests the optional diagnostic at +0x28, conditionally releases the
buffer at +0x30 and clears +0x79. The unwind path repeats those releases.
The 292-byte copy uses a different capacity test during unwind.

At `0x5a2f550` the state table at `0x938f54` selects entry, completed,
poisoned and suspended branches. Entry copies seconds to +8. Both signs
of zero complete immediately. Unordered values reach the inner future
at +0x10. Its poll at `0x5a2f760` also has a direct caller at
`0x5a5fd20`, with three 1.0 values in the inlined outer and inner frames.
The two source locations are `base/src/lu.rs` 63:46 and 74:57. Both
scheduler variants decrement an Arc and then release the timer.

## Implementation and limits

[NodePort](../../../src/node-runtime/src/node_port.rs) exposes the observed
address without opening a socket. [Listener::bind](../../../src/net-utils/src/tcp/incoming.rs)
retains the requested port together with the Tokio listener inside the
retry result. [AsyncSleepRetry](../../../src/net-utils/src/tcp/listener.rs)
forces the shared argument cache on first poll, formats each failure and
holds the error and last diagnostic through the delay. The private test
observer borrows the diagnostic before it moves. No external log sink or
meaning for the extra 11 is assumed. Tests check pending without retry,
last-error lifetime, timer-before-error cancellation, both zero signs,
invalid durations, finite exhaustion and the 1999/2000 ms boundary. The
[separate process test](../../../src/net-utils/tests/tcp_bind_arguments.rs)
distinguishes the initializer panic from attempting Tokio I/O first.

[Main probe](src/main.rs) takes poll and drop addresses for bind and accept
plus an I/O error drop root. [Timer probe](src/timer.rs) uses the same
unmodified Rust module via include! to retain both private poll addresses.
Neither polls a future. [Records](records.json) preserve the full FDE and
[raw rebuild](rebuilt.hex) offsets in decoded bytes. Each source function
is a complete ThinLTO STT_FUNC. The mask is four bytes per PC32, PLT32
or GOTPCREL relocation. Every operand in the nine new equal-size records
and one existing Sleep record is checked independently. The test flips
each of the 1,295 unmasked bytes and redirects each of the 77 operands.
It also resolves the four table targets on both sides. The source
coordinates differ. Matching an operand's role leaves the bytes of its
destination as a separate question.

| Target | Node bytes | Rebuilt | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: | ---: |
| Outer delay 0x5a2f550 | 273 | 273 | 228 | 213/213 |
| Delay drop 0x5a52790 | 126 | 126 | 106 | 102/102 |
| Retry drops B and inlined | 287 each | 287 | 253 / 261 | 247/247 each |
| Inner delay drops A, B and inlined | 114 each | 114 | 90 / 90 / 94 | 90/90 each |
| Sleep drops A and B | 96 each | 96 | 74 / 74 | 72/72 each |
| Bind polls | 2727 / 2722 | 2550 | — | — |
| Inlined delay polls A and B | 955 each | 953 | — | — |
| Separate inner delay | 784 | 772 | — | — |
| Retry drop A | 292 | 287 | — | — |
| Timer entry drops | 136 each | 210 | — | — |
| Locally called I/O error drops | 209 each | 173 | — | — |

The delay poll belongs to Foundation. The eight new cancellation bodies
(1,234 bytes) are core drop glue used by transport, including the former
retry B mismatch. Retry A stays a mismatch under the same classification.
The two NodePort polls are runtime callers. No partial extent receives
credit. The existing Sleep and I/O error records keep their provenance.
Although a separate 209-byte error drop exists in the build, the actual
local retry call reaches the 173-byte copy. The bind input boundary,
inlining of bind_addr, indirect drop identities, panic paths, data layout
and original compiler graph remain open. No transport gate is advanced.

## Later source change

The [delay packet](../RE-012-node115-listen-bind-delay/README.md) closes the
three delay poll extents with a generic argument in listener.rs. The saved
records and `rebuilt.hex` here describe the former source. Replay `proof.py`
with that file from `git show 3a5cd51ec:src/net-utils/src/tcp/listener.rs`.

## Offline reproduction

Use Linux x86-64, cached crates, Rust 1.95.0 (LLVM 22.1.2), Python 3.14.10
and the pinned ELF. The release profile selects ThinLTO, overflow checks,
24 units for net-utils and eight for each probe. The accept and peer
probes retain their respective locked dependencies and profiles.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-listen-bind
for dir in work/listen-a work/listen-b; do
  for bin in listen-bind timer; do
    CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --release \
      --locked --offline --manifest-path "$p/Cargo.toml" --bin "$bin" -- -Ccodegen-units=8
  done
  python3 -B "$p/proof.py" "$dir"
  CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release \
    --locked --offline --manifest-path "$prefix-incoming/Cargo.toml"
  CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --release \
    --locked --offline --manifest-path "$prefix-receive-select/Cargo.toml" --bin stream -- -Ccodegen-units=6
  for dep in incoming receive-select; do python3 -B "$p/dependents.py" "$dep" "$dir"; done
done
for opts in '' '--features async-tcp' '--features peer-stream' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib node_port::tests
for pattern in node115_retry_state '*transport*115' '*accept4*115' lu_unfold_channel_115 \
               lu_unfold_state_115 verify_peer_115 node115_channel_repoll_terminal; do
  python3 -B -m unittest discover -s tests -p "test_$pattern.py"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Earlier comparisons

[Dependent replay](dependents.py) checks the updated [accept](incoming.json)
and [peer](receive-select.json) objects. The accept poll changed from
4560 to 4557 bytes. The 290-byte tick and the peer drivers changed bytes.
Every earlier matched body, binding and complete target trace must still
agree. The historical retry probe uses the original listener directly.
To reproduce the earlier accept and peer comparisons in isolation, use
these archived input files under ignored work/.

```bash
set -eu
prefix=research/work-items/RE-012-node115
p=$prefix-listen-bind
incoming=$prefix-incoming
tree=$(mktemp -d work/listen-prior.XXXXXX)
mkdir -p "$tree/src/net-utils" "$tree/research/work-items"
for src in "$PWD"/src/*; do
  if [ "${src##*/}" != net-utils ]; then ln -s "$src" "$tree/src/"; fi
done
cp -r src/net-utils/{src,Cargo.toml} "$tree/src/net-utils/"
cp "$p/listener-before.txt" "$tree/src/net-utils/src/tcp/listener.rs"
cp "$p/listener-tests-before.txt" "$tree/src/net-utils/src/tcp/listener/tests.rs"
cp "$p/incoming-before.txt" "$tree/src/net-utils/src/tcp/incoming.rs"
cp -r "$incoming" "$tree/research/work-items/"
out="$PWD/$tree/out"
(cd "$tree" && CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$incoming/Cargo.toml" --release --offline --locked)
python3 -B "$incoming/check.py" "$out"
peer=$prefix-receive-select
cp -r "$peer" "$tree/research/work-items/"
(cd "$tree" && CARGO_TARGET_DIR="$out" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --release --offline --locked --bin stream --manifest-path "$peer/Cargo.toml" -- -Ccodegen-units=6)
python3 -B "$peer/replay.py" "$out"
```

## Evidence

- Change types: non-ui
- Test results: [Offline output](validation.txt) includes the five transport configurations, the port test, 291 focused Python tests and repeated loopback tests. The earlier [repository test run](../RE-012-node115-admission-diagnostics/validation.txt) had failures in 79 of 1,793 files and predates this packet.
- Proof of change: The synthetic rejected argument reached Tokio before the change. Now the cache rejects it on first poll. A loopback bind retries only after the full two-second delay. Two build directories reproduced the nine additional relocation-qualified bodies and the remaining mismatches.
- Runtime logs: [Redacted logs](validation.txt) cover local synthetic tests and compiler comparisons. No public network, private key, captured executable, chain action, hosted CI or container run.

## Exhausted retry text

Both standalone polls format the final error in two stages. The reason
(template `0x444d45`) goes through `0x2600610` and the attempt count through
`0x2600090`, as loaded at `0x2a64354`/`0x2a6436d` and
`0x2b907c4`/`0x2b907dd`. Each 120-byte adapter stores a budget of `0x2710`,
tests it for zero after writing and then appends `[...]` from `0x5f2605`.
The source now applies the shared [limited adapter](../../../src/node115-base/src/limited_display.rs)
to both values. The prefix counts toward the first limit and an exact fit is
also marked. A source test covers one byte below, equal to and above the
limit, and a two-byte character across it.

## Open: how Tokio's bind_addr reaches the standalone polls

The two standalone polls (2,727 and 2,722 bytes) are still unmatched. These
are scratch measurements with rustc 1.95.0, ThinLTO and eight final units.
They used an async `listen(NodePort)` caller that is not in the source tree.
Similarity is the instruction sequence ratio against A and B, not a byte match.

| Tokio 1.53.1 input | Bytes | A | B |
| --- | --- | --- | --- |
| Unmodified | 2,615 | 0.454 | 0.447 |
| Unmodified, Tokio in 1 to 64 units | 2,615 to 2,671 | 0.452 to 0.454 | 0.445 to 0.447 |
| Unmodified, import limit 100 to 400 | 2,615 | 0.454 | 0.447 |
| Unmodified, inline threshold 256 | 2,934 | 0.413 | 0.406 |
| `#[inline]` on bind_addr | 2,743 | 0.908 | 0.928 |
| Same without MIR inlining | 2,743 | 0.908 | not recorded |
| `#[inline]` and one exported bind_addr | 2,735 | 0.944 | 0.964 |

The last row imports an already optimized `bind_addr`. Against B it leaves
one spill choice (node keeps the driver handle in r14 and spills the
descriptor) with the resulting stack offsets. A also has a different landing
pad layout. Unmodified Tokio imports `bind_addr` but keeps the call. The
call stops surviving between thresholds 255 and 256. The hinted input is a
diagnostic and no claim that the node's vendored Tokio carries that attribute.

The packet lockfile gained the two in-tree path crates that the base crate
now depends on. `--locked` had failed on main since they were added. Two
clean builds with the changed listener source still give the three
[delay polls](../RE-012-node115-listen-bind-delay/README.md) with unchanged
records and linked bytes.

## Bind-closure extent follow-up (issue #3927)

A [separate diagnostic packet](bind-closure/README.md) records the focused Rust
1.95.0 CFG/FDE/object comparison. Its best candidate has A's exact 2,727-byte
FDE extent and reproducible object bytes, but relocation-qualified comparison
rejects it with 2,158 unmasked differences; B remains a five-byte extent
mismatch. The candidate also introduced source-level `.into()` inference and
test regressions, so no implementation edit was promoted. The two bind rows and
all full-scope gates remain unchanged. The packet separates native observations,
inferred source ownership and unresolved Tokio/descriptor/layout provenance.
