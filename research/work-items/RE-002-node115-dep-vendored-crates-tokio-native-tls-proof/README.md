# RE-002 #3929 · Tokio native TLS connector cleanup on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All code and metadata addresses are original ELF VAs. Only this packet changes.
The question is whether one public connect-future drop implementation can
account for both registered HSE sites despite the different callee classes
reported by RE-001-node115-rule-h-cgu-copy-split.

## Observations

| HSE start | Poll caller | Outer drop | Raw equal | Predicted equal | Wrong peer equal | LSDA |
|---|---|---|---:|---:|---:|---|
| 0x15da450 | 0x15d09e0 | 0x15dbe70 | 99/125 | 125/125 | 113/125 | 0x182d00 |
| 0x16db1b0 | 0x16d82c0 | 0x16dc0f0 | 100/125 | 125/125 | 110/125 | 0x19342c |

The fresh ET_REL text matches RE-002-i3929-harness-same-extent-census
bodies.bin offset 47954 and its two records. object.json contains the build
hex, eight ELF relocations with full symbols per body, frame and exception
bytes. offline.log lists every raw difference and predicted code digest.
Existing catalogue IDs node115-i3929-hse-15da450 and node115-i3929-hse-16db1b0
are candidates for placement review, with zero new text extent. The two
32-byte .gcc_except_table records are additional data candidates.

Each outer drop tests byte +0x39 and passes +0x40 for state 4 to the
same function reached twice by its poll caller. In each poll caller two
handshake drops precede those two connector drops. The poll's own TCP
cleanup gives the PollEvented / close / Registration sequence, with close
and Registration repeated on cleanup. See peers() for instruction offsets
and offline.log for the four distinct direct-call fields per copy including
the repeated Registration destination. This extends the peer observations
in RE-002-node115-tokio-tls-connector-drops-link to the enclosing connector.
Imports come from dynamic relocations and PLT decoding. The panic slot is
the relative relocation to the catalogue panic_in_cleanup body 0x1680cab.
The verifier predicts S+A-P or GOT-slot+A-P from these independent inputs
before comparing either measured body. No operand masks or binary edits.

Within the connector drop, byte +0xe0 selects the TCP path for zero,
a tail transfer with +0x38 for 3, and return otherwise. The TCP path
skips close for fd -1 at +0x18. The exception table covers [36,44)
with landing pad +86, which repeats the fd test and drops Registration
before resuming unwind. [103,111) routes to +119, panic_in_cleanup.
Changing the first nonzero landing offset from 86 to 87 fails the table
check. Swapping peer sets fails both code comparisons.

The verifier checks the indexed FDEs against .eh_frame, including CIE
encodings and LSDA links. Each 72-byte object frame differs in 10 bytes
within the CIE reference and two PC-relative links. The remaining 60
bytes including the 51-byte CFI suffix agree. No independent prediction
of frame placement, CIE sharing or LSDA addresses is claimed. Each LSDA
matches all 32 bytes directly with no object relocations.

## Provenance and limits

RE-002-node115-vendor-inventory names only src/lib.rs for this dependency.
RE-002-build-provenance records one directory occurrence at file offset
0x442fa1, confirmed in .rodata. Neither gives a version. The public MIT
tokio-native-tls 0.3.1 archive SHA-256 is
`bbae76ab933c85776efabc971569dd6119c580d8f5d448769dec1764bf796ef2`.
Its src/lib.rs lines 307–311 await handshake in connect. The existing
probe locks hyper 0.14.16, hyper-tls 0.5.0, tokio 1.53.1, native-tls
0.2.18 and openssl 0.10.82. Cargo.lock SHA-256 is
`1638fc4856f6cc82fada9bbab0019049610af74dfc31ca156c1ba1db95d35d13`.

These are sufficient build inputs for this drop specialization. Type
names and the interpretation as suspended handshake cleanup are inferred
from the object and caller paths. The differing helper bodies remain
distinct. This does not identify the node's exact dependency graph,
exclude local vendor or Hyper fork edits, or settle the different
native-tls probe leads in the poll labels. Full poll implementation,
helper equivalence and private behavior remain open. No gate change.

## Offline replay

Build started on f7af0efa5b74dcab057d07570eaa72276c5af13e.
Checked unchanged harness and census inputs and replayed on
2c805381113feb492106d1a1f7125d14f4204835.
Rust 1.95.0 (59807616e), LLVM 22.1.2, x86_64-unknown-linux-gnu,
release opt-level 3, overflow checks, ThinLTO. Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. No captured execution.
The initial offline build lacked hyper. Cache preparation used only
`cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$h"`
with the manifest below. The standalone check needs no Cargo cache.

```sh
set -e
p=research/work-items/RE-002-node115-dep-vendored-crates-tokio-native-tls-proof
h=research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness/Cargo.toml
mkdir -p work/tnt
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/tnt/check.log
cmp "$p/offline.log" work/tnt/check.log
# Rebuild with the locked cache
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked -j2 --target-dir work/tnt/build --manifest-path "$h"
python3 "$p/extract.py" work/tnt/build/release/deps >work/tnt/replay.json
cmp "$p/object.json" work/tnt/replay.json
```

make doctor passed. make verify exited 2 in verify_packets with a
digest mismatch for src/node115-agent-erase-state/nonce.rs on the
tested base. Earlier main stopped on ../../../tools/node115_lu_bintableinit_caller_6sites.py.
Neither file belongs to this packet. No full-suite claim.
