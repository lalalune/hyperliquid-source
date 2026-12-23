# RE-010 #3919 · Exchange inline history preparation, part-exchange-05

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `7f21f18d2f99514a8d8d5c84635931ecb883bada` plus this change.
The submitted Git commit identifies the tested tree. MIT, independently authored.
Static offline analysis only.

## Question and finding

Does reaching the RE-014 lane 0 endpoint mean the preparation call is skipped?
[The frozen owner record](../RE-014-exchange-freeze-prelude-115/owners.json)
ends at 0x2d257bc. That address starts a further 62-byte block of 17 instructions.
At height 1000, outer and freeze tags 0, cadence 1000, control returns to the
preparation call with both active flags clear. Cadence 1001 exits to 0x2d27112.
This distinction affects which heights reach the hash writer bridge.

The verifier reads actual .eh_frame FDE starts and ranges through the repository
ELF reader, checks complete linear decoding of four ranges and follows selected
edges only. The [third-step evidence](../RE-008-third-step-caller-115/README.md)
provides caller context. Direct calls at 0x2d24ed9 and 0x2d2766f enter
0x2d25620..0x2d275c3. The prefix loads RSI from outer+0x450 and R15 from
RSI+0x28. At 0x2d256f9 a clear BL selects the extra block. It loads RCX from
RSI+0x39c8 and checks the upper half of R15 OR RCX. Zero selects DIV ECX at
0x2d257ea, otherwise DIV RCX at 0x2d257d4. Both clear EDX first. Nonzero
remainder branches to 0x2d27112. Zero goes back to 0x2d256ff and reaches
0x2d25712 calling 0x2bb37c0 with RDX=outer+0x330 and RCX=outer+0x20.

Height, cadence and inline history are inferred roles. The verifier seeds the
post-load registers at 0x2d25642 and uses the existing static instruction model
with one additional read at context+0x39c8. It stops at cold entries, sentinel
handoff, the call, the remainder exit or a DIV with zero operand. The last
case identifies instruction width only. No configuration reachability, fault
handling, helper execution, complete return or Rust ABI claim.

## Changes and uncertainty

In src/node115-exchange-freeze-prelude the dependency-free no_std lib.rs now
exposes inline_step using the existing classifier, with ZeroDivisor for the
two DIV boundaries. input_only_driver.rs lane 3 exercises it. README.md
distinguishes the old basic prefix (lane 0) and positive secondary API
(lanes 1 and 2). Existing target-smoke.tsv and adversarial_115.rs stay intact.
tests/inline_step.rs checks both widths, a high divisor, remainders and bypass
ordering. No shared changes or new Cargo dependencies.

At the tested base no registered code window overlapped the 8,099-byte owner.
The seed list is empty. Recomparison of the [registered bridge](../RE-009-i3923-abci-relocations/comparison.json)
against the ELF gives 465/515 raw equal, 50 differing bytes inside 13 surviving
four-byte relocation fields. No masks applied. The log includes the new O3
Rust symbol in hex, its incoming .eh_frame PC32 relocation and the absence of
code relocations or calls. Its standalone scalar ABI differs from the owner.
No byte identity, new registerable window, unwind match or gate change.

## Replay from repository root

Use Python with Capstone 5.0.7 and pyelftools 0.32, Linux x86-64 rustc 1.95.0.

```sh
mkdir -p work/p05
p=src/node115-exchange-freeze-prelude
d=research/work-items/RE-010-node115-part-exchange-05-proof
make doctor
make verify
CARGO_TARGET_DIR=work/p05/cargo cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/Cargo.toml" -q
CARGO_TARGET_DIR=work/p05/cargo cargo +1.95.0 test --release --locked --offline -j2 --manifest-path "$p/Cargo.toml" -q
python3 -m unittest tests.test_exchange_freeze_115 tests.test_exchange_freeze_115_rust tests.test_rust_secondary_mutation_binding_order
python3 "$d/verify.py" >work/p05/replay
cmp "$d/offline.log" work/p05/replay
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Seven Rust tests per profile and 14 Python tests passed. The verifier builds
the library and input-only driver at O0 and O3 and compares 2,064 rows per
build. Of 648 rows reaching the extra block, 153 prepare, 414 skip and 81
reach a zero DIV operand. Counts describe this finite corpus. Controls reject
a swapped narrow remainder edge and detect changing the input cadence from
1000 to 1001 against the original target result. Raw output in offline.log.
