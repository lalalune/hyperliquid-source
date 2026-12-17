# RE-010 #3924 pending cutoff through schedule dispatch

Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 92ba209ad0c65b548e205d49b832b7ee6125a436 could enqueue but had no
extraction or delivery. Static offline checks only. Prior leads in
RE-010-start-fee-trial-115 and RE-010-node115-delayer-state-projection.

## Reproduce from the repository root

~~~sh
d=research/work-items/RE-010-node115-router-callers/pending-cutoff
python3 -B "$d/replay.py" | diff - "$d/static.log"
python3 -B "$d/../pending-append/replay.py" | diff - "$d/../pending-append/static.log"
mkdir -p work/dispatch
rustc +1.95.0 --edition=2021 -O --test "$d/build.rs" -o work/dispatch/check
work/dispatch/check
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test preflight_delay --test callers --test handler_admission --test stream_handlers --test replies --test wrapped_handlers --test pending
sha256sum -c "$d/inputs.sha256"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

static.log includes tool versions, FDE bounds and hashes, selected
original ELF VA instructions and complete cutoff code. The caller at
0x2d237ad passes exchange +0x40c0 and its +0x60 clock via the relocation
at 0x64e4f00. On the contiguous path 0x3bed9f7 calls 0x3d5c5d0 on
40-byte buckets. Signed date precedes unsigned seconds and nanoseconds.
The returned index becomes the prefix length at 0x3bedb73. The suffix
goes to the new queue via 0x3bedb77 and 0x3bede01. The old prefix
feeds the collector at 0x3bedea2. The projection assumes ascending
iteration and stable vector order. The collector itself remains open.

0x3bedea7 saturates the subtraction by extracted length. Per 328-byte
row the key starts at +0x110. The linear lookup skips missing entries
and the common decrement at 0x3bee084 selects removal for prior counts
zero and one. The static interpreter checked 20 total and five user
transitions, stopping before collection removal. The engine passes the
extracted range and exchange through 0x231bf90 to 0x27048a0. Rust
dispatch_pending uses the same clock for extraction, expiry and local
handlers. The integration test queues a later bucket first. Equality
retains all four rows. One nanosecond later three reach the stream,
producing schedule success, early rejection and expiry. Only two reach
dispatch. Underflow and missing entry tests cover inconsistent counts.

## Comparison and limits

Two rustc 1.95.0 --edition=2021 --crate-type=lib -O --emit=obj builds
of build.rs instantiate the live generic search with opaque 328-byte
elements. Its 40-byte bucket layout is sufficient, since the search
never reads the vector payload. nm and objcopy select the entire
pending_before symbol. compiler.hex contains compiler output alone.
comparison.json proposes the rust-core slice partition_point
specialization for coordinator review. One complete FDE
[0x3d5c5d0,0x3d5c67a) matches 170/170 raw bytes, no masks, external
calls or text relocations. The object unwind relocation is logged
separately. No assertion about the original symbol or crate provenance.

195 static cases use prefixes of the key list in build.rs. Columns are
prefix length, cutoff triple and returned index. The optimized standalone
Rust test agrees on all cases. Changing setb to setbe admits equality.
Every single-position low-bit change and both length changes fail raw
comparison. 128 focused Cargo tests passed including the prior 48 append
cases. rust.log omits compiler diagnostics. Earlier input lists remain
historical. See inputs.sha256 for this replay.

The Rust queue uses a contiguous sorted vector. Wrapped ring and tree
storage, ownership, allocation, unwinding, full caller identity and the
complete module gate remain open. Next verify the collector's flattening
order and wrapped-segment cutoff with target-derived cases.
