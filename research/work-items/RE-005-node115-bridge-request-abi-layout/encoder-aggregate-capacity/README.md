# RE-005 #3917 Bridge request aggregate capacity and failure order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 6299c35dad4051109095d25e557193ba8a26a961. Independent MIT Rust
in src/node115-bridge-request-abi/src/lib.rs using the crate's
existing recursive WordLayout projections. This is common encoder
behavior with no new first-party attribution.

## Reproduce

Repository root, Python 3.12 with assertions, rustc 1.95.0 with
default linker. No target execution. The offline RE-011 interpreter
uses detached synthetic memory. Only rebuilt Rust runs natively.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/encoder-aggregate-capacity
bash "$p/run.sh" >work/agg3
cmp "$p/offline.log" work/agg3
sha256sum -c "$p/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in layout-unwind encoder-return; do
  bash "$d/invalidation-$x/run.sh" >"work/agg-$x"
done
~~~

## Evidence

Change types: non-ui
Test results: Two identical replays, 75/75 per opt 0 and 3. [Regression results](regression.txt).
Proof of change: Previously only per-layout sizes were available. encoder_word_capacity now combines the projections and distinguishes three aggregate overflow sites.
Runtime logs: [Input hashes, ELF FDEs, dispatch table, call order, sizes, overflow diagnostics and mutations](offline.log).

At ELF VA 0x44e6cfd slot 0x64e0140 reaches 0x169e350.
Six tag-seven requests follow actual normalization. The remaining
69 cases replace the call at 0x169e371 with normalized descriptors
to test boundaries without allocating payloads. In the log s, d and
a represent static, dynamic and array classes. The two visits per
complete element call 0x169e650 and 0x169e6d0 in order. Carry after
head addition at 0x169e3b8 selects 0x6408dd0, after tail at
0x169e3c9 selects 0x6408de8 and after the final sum at 0x169e3da
selects 0x6408db8. These are RDI values at 0x169e50c. Rust exposes
inferred diagnostic names only. The largest aligned sum 4294967264
reaches 0x169e3f2 with 137438952448 bytes. Zero skips allocation
and reaches 0x169e445 with capacity zero and pointer one.

## Limits and controls

Compare exact capacity and projected allocation bytes or failure
site without masking. The probe widens capacity before multiplying
by 32. Reversing the head carry on [s134217727,s1] still reports
Head but after one visit instead of three. Preserve both traces.
Using nonoverflowing inputs distinguishes each inverted carry and
a changed allocation shift. Stop before allocation or panic.
No claim about payload reachability for synthetic extremes, inner
panic identity, compiled windows, registrations or gates. Next trace
the normalizer's partial initialization cleanup at 0x169c190.
make verify passed on the synced base. make catalogue-check reported
stale research/catalogue/components.json. Shared files untouched.
