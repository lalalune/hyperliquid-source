# RE-012 #3927 · Does a failed greeting redraw the peer?

Node-runtime Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 63bf0d448224a633095352f884c279b45f32b0f7. Independent MIT Rust
in src/node115-peer-queue/connect/registration/deadline and its parent module.

## Evidence

Change types: non-ui

Proof of change: [Greeting arbitration](../greeting-arbitration/) stopped
at release. The new continuation consumes that failure and its originating
attempt. The saved selector and address at +0x1ea and +0x1e4 survive
the delay. 0x2b68b26 supplies 2.0 to the [shared delay](../../RE-012-node115-tcp-reports/delay-poll/).
For exponent 1024 the restored significand shifts right 51 places,
leaving two seconds and zero fractional bits at the sleep constructor.
A pending poll saves both tags as 3 and queue tag 6. The outer timer
then decides suspension versus cancellation. On cancellation table
0x60b9c0 index 3 checks both tags relative to the +0x70 base, releases
the handle and tails to 0x2ca0790. Resume via 0x604ac4 index 6 and
the two inner index 3 entries bypasses all construction. Ready releases
the timer and sets tags 1, skipping duplicate cleanup at 0x2b68b54.
0x2b68ba2 reloads both inputs and jumps to 0x2b6804e, rebuilding a
fresh [IPv4 connect](../first-connect/) at selector zero. No queue draw,
deadline refresh or intervening outer poll on this edge.

Runtime logs: offline.log contains tools, source and FDE hashes, selected
ELF VA instructions (file offset VA minus 4096), identity-mapped table
bytes and offline Rust results. X releases the socket, followed by LE
seconds. T polls sleep, O polls the original deadline (LE seconds and
nanos), P suspends, D drops sleep, E expires, S requests a socket followed
by connect address and retained flags. The first probe captured only a
reference field, producing DT instead of TD. Retaining the whole guard
corrected the probe without changing the expected order.

Test results: 15360 traces per profile including 4608 cancellations,
27 instruction mutations rejected and 33 existing tests per profile.
replay.diff records only source hashes for the module declaration and
upstream sender. Strict Clippy and baseline make verify passed. Baseline
make catalogue-check reported stale research/catalogue/byte-coverage.json.

## Replay from root at this revision

~~~sh
p=research/work-items/RE-012-node115-peer-response-queue
q=$p/retry-delay
python3 -B "$q/check.py" | sed 's/ *$//' | diff - "$q/offline.log"
bash "$p/draw/test.sh" | diff - "$q/test.log"
cargo clippy --manifest-path src/node115-peer-queue/Cargo.toml --locked --offline --all-targets -- -D warnings
python3 -B "$p/greeting-arbitration/check.py" | sed 's/ *$//' | diff -U0 "$p/greeting-arbitration/offline.log" - | tail -n+3 | diff - "$q/replay.diff"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Static only. Scripted timer and socket effects assume ordinary returns,
unchanged attempt inputs and successful scheduling. No executor, target
execution, unwind, compiler placement, registration or gate. Next resolve
the greeting encoder extent against the target reserve calls.
