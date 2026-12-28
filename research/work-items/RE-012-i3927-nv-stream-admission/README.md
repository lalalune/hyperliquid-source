# RE-012 #3927 NV stream admission at 0x5a89540

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 0568940cea. The target was read as data. The compiled probe was never run.

## Which blocks reach the wait loop?

The [NV poll](../RE-012-i3927-node-runtime-dec24-wave41/) at 0x5a897e0
loads the block and attachment owners. At 0x5a8982e it calls through
0x64ebfd0 to the complete FDE [0x5a89540, 0x5a897d4). That poll previously
used a stand-in for this call. [admit.rs](admit.rs) reconstructs the
callee. The [first append](../RE-017-node115-replay-worker-first-append/)
and [delivery experiments](../RE-012-node115-gossip-nv-delivery/) establish
its inputs, output use and attribution to node-runtime.

The incoming parent is selected before the comparison at 0x5a895e3.
A sentinel at owner +0x28 selects the short representation. Otherwise
the second certificate at +0xb8 takes precedence when present. When
the buffer is empty the comparison uses stream +0x110. With a retained
block it uses that block's round plus one, saturating at u64::MAX.

| Condition in order | Result and ownership |
| --- | --- |
| Parent differs | Error 48 with the incoming parent. Release both owners. |
| Proof absent, 100 or more rows | Error 46 with the 27-byte limit message. Release both owners. |
| Proof absent, at most 99 rows | Append the owners to the buffer. Return success with no batch. |
| Proof present | Read the committed round at +0x340. Take the buffer, reset the source to (0, 8, 0), append the owners to the moved vector and return the batch. |

Both growth calls use 0x64e5020. The releases distinguish slots 0x64e4f98
and 0x64e4fa0. The unwind paths call the pair destructor at 0x5a3cfc0
three times across separate paths and the vector destructor at 0x5a41650
once. At 0x5a8961b and 0x5a89626 two 16-byte loads cover one string at
0x93ba20, starting at byte 11 and byte 0 respectively.

## Comparison and limits

[verify.py](verify.py) stages a temporary copy of the existing poll
harness and replaces its layout model and admission method. [base.rs](base.rs)
offers views of fields used by this FDE. Opaque fields, inferred names
and the stand-in destructors do not establish the complete block layout.
The unrelated apply method stays a stand-in.

Rust 1.95.0, ThinLTO, 16 codegen units, optimization level 3 and overflow
checks produce [two 660-byte bodies](compiler.json). Calling the header
accessor directly gives 15 differences outside relocation fields.
Using the round method gives 603 raw-equal bytes before placement and
all 592 fixed bytes equal. The CIE, CFA, range, personality, LSDA and
type references agree. [The field record](records.json) lists two PC32,
five PLT32 and ten GOTPCREL operands. The verifier computes each signed
displacement from its assigned symbol address, addend and field address.
The [placed result](placed.bin) agrees on 660 bytes. Symbol addresses use
the target layout. Helper equivalence and independent linking remain open.

## Reproduction

```sh
P=research/work-items/RE-012-i3927-nv-stream-admission
python3 -B "$P/verify.py"
python3 -B "$P/verify.py" --rebuild
python3 -B tools/run_tests.py --only test_node_runtime_nv_stream_admission_115.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_stream
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.14.10, Rust 1.95.0 and LLVM 22.1.2.
The checks cover each byte and displacement, a swapped owner release
and the independent runtime's existing NV delivery scenarios.

Proof of change: The [function inventory](../RE-012-node115-node-runtime-function-inventory/admission.log)
adds one counted and matched function. The [direct caller audit](../RE-012-node115-node-runtime-call-target-closure/admission.log)
retains 2,363 distinct targets. The 35 unmatched bodies remain open.

Runtime logs: [Offline comparison](offline.log) and [Rust test and field audit](checks.log).
