# RE-010 · SpotSend central admission at 0x2c09980

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f23b9a612f00176e1b2ec829aee6d9bde9c9a400. Addresses are linked VAs.

## Which bytes belong to arm 29?

Walking central jump table 0x609f00 from entry 29 reaches the call at
0x2bdaff5. Its destination is the complete 1,645-byte FDE
0x2c09980..0x2c09fed. The [Rust object](rebuilt.hex) agrees on 1,571
raw bytes and all 1,569 bytes outside the 19 four-byte RELA fields.
Each such field is zero with addend −4 in the object. Placing the
operands using the [recorded bindings](records.json) reproduces the
entire text. This includes the two dynamic imports, five relative GOT
bindings, the direct calls and the bounds panic location operand.

After override, alias and prior-key checks, the length at action +0x28
is rejected at 101 bytes with 0x158 and the header address at +0x18.
A nonzero spot flag at exchange +0x42ac rejects with 0x108 before the
lookup through 0x64e50f8. A miss returns 0x107 with an owned copy.
A hit feeds token key 4 and two absent DEX endpoints to 0x451e890.
The checks at 0x2c202b0 and 0x2c206b0 receive the effective user.
The handoff at 0x245b750 retains the original user.

The [comparison source](main.rs) imports the production key declarations
and [transfer collector](../../../src/action-dispatch/src/transfers.rs)
without its inline hint. Keeping lookup on a borrowed string separate
from selection recovers the pointer, length and capacity store order.
The compiler setting `-cold-callsite-rel-freq=1` reproduces the outlined
cleanup call. The original source organization and compiler settings
remain unknown. The allocator and alias-map types use the existing
[comparison harness](../RE-010-node115-hip3-liquidator-transfer/main.rs).
ABI projections assume valid inputs. External declarations leave the
callee implementations unresolved. Only the route function is counted.

The 84-byte FDE at 0x11897b8 and object record have identical CFI after
the header and encoded references. The 40 LSDA bytes at 0x26ccb8 agree.
The IndexMap bounds location at 0x6493b30 differs in path and line
(762 in the target, 697 in the rebuild). This data, the callees and
whole-ELF placement remain outside text credit. Identity stays open.

## Evidence

Change types: non-ui

Proof of change: [Raw comparison, source digests and relocation records](records.json).

Test results: Two fresh object builds agree. Eleven targeted tests passed,
including wrong symbols, masks, linked fields, guards, error stores,
truncation, frame, location and LSDA corruption.

Runtime logs: [Offline build, tests and Cargo summaries](offline.log).
No captured binary was executed. Reproduce from the repository root
with Python 3.12, Capstone 5.0.7 and rustc 1.95.0.

~~~sh
p=research/work-items/RE-010-node115-spot-send-admission
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_spot_send_admission_115 tests.test_action_dispatch_transfer_handlers_115 tests.test_action_dispatch_closure_115
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
