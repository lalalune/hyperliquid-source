# RE-005 #3917 Bridge invalidation construction across three frames

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. MIT Rust and local
probe adapted from the sibling unwind-cleanup packet.

## Reproduce

From repository root, assertions enabled, Python 3.12 and rustc 1.95.0
with default linker. Only synthetic inputs and offline static interpretation.
Use this revision's source for exact recorded hashes.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/invalidation-construction-unwind
bash "$p/run.sh" >work/construction.log
cmp "$p/offline.log" work/construction.log
sha256sum -c "$p/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
for x in token-storage unwind-cleanup native-array encoder-handoff encoder-return; do
  bash "$d/invalidation-$x/run.sh" >"work/reg-$x"
done
~~~

## Evidence

Change types: non-ui
Test results: 110/110 traces at each of opt 0 and 3. Four independent byte changes alter the trace.
Proof of change: encoder_input stopped on error. encoder_input_with_unwind in src/node115-bridge-request-abi/src/invalidation.rs joins the inner cleanup to both outer failure paths.
Runtime logs: [Target bytes, LSDA, handler arguments, releases and Rust comparisons](offline.log).

The sibling encoder-handoff caller at ELF VA 0x4526c36 reaches
[0x44e6c40,0x44e6de4). Its LSDA at 0x33cbc0 maps the handler
call at 0x44e6d52 to 0x44e6dac. Release label capacity then input
capacity times 32, skipping each zero independently. Conversely
0x44e6c88 routes to 0x44e6d6d. After the 0x3da7c40 conversion
resumes, drop the staged tag 6 via 0x44e1830 then free 120 bytes.
Both end at 0x44e6ddf with the same synthetic exception pointer.

Inject at error handler calls only. Restore saved registers according
to each prologue and check return PCs 0x3da7cf9 and 0x44e6c8d.
Compare partial length, ordered pointer/size pairs and error class
without masks. Check untouched output and handler alignment including
zero for overflow. Cover every failed allocation for 1, 3, 8 and 32
messages, empty vectors, spare capacity, floor(INT64_MAX/40) and
its successor. Mutate both element strides, outer free size and
label capacity offset in memory only.

## Limits

Conditional on propagation. No claim of actual handler behavior,
allocator identity, full compiler match, registration or gate.
Next follow the separate encoder landing at 0x44e6d5a.

[Focused regression log](regression.txt) includes 21 tests per profile.
make verify passed on the base. make catalogue-check fails on unchanged
research/catalogue/components.json. Comparing implementation_paths
to research/components.json identifies the unrelated dex-registry
entry src/node115-dex-registry-l1map-option-keys. Left both untouched.
