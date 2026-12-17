# RE-008 · Consensus proposer sort unwind records

Issue #3926. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9ec5f780ecdb112366fdb99e1096568d990782c7. All addresses are ELF VAs.
Static parsing only. Neither the captures nor the release harnesses are executed.

## Evidence

Change types: non-ui

Proof of change: The seven previously compared proposer sort functions
have exact .text bounds. This packet separately checks their frame programs,
personality and exception tables. It adds no byte windows or gate credit.
The [short sorts](../RE-008-node115-consensus-high-proposer-order/README.md),
[pivot and sort4 helpers](../RE-008-node115-consensus-high-proposer-pivots/README.md)
and [scratch sort](../RE-008-node115-consensus-high-proposer-scratch/README.md)
provide the compiler symbols, raw body hashes on both sides and call targets.

Only the scratch sort at 0x54011a0 has a personality and LSDA. Its 15-byte
table `ffff010bb90b06c10b00bf0b220000` identifies the six-byte panic call
at +1465 (0x5401759) with landing pad +1473 (0x5401761), action 0.
The next range [+1471,+1505) has no landing pad. Both images resolve
rust_eh_personality. The table has no types or filters. This associates
the cleanup with the ordering violation call specifically. The target
saves the exception pointer in R15, loads destination, source and length
from the stack, calls memcpy at 0x5401773, then passes the saved exception
to _Unwind_Resume at 0x540177c. The table alone does not establish
whether a particular comparator input can trigger the panic.

For each side records.json retains the actual eight-byte .eh_frame_hdr
entry and index, CIE and FDE bytes, decoded table and body hash. The
verifier checks data-relative signed offsets against the start and FDE
and checks that the header points at .eh_frame. It compares resolved
addresses by referent. The linked frame comparison uses the range and
CFA tail, including padding, with the LSDA pointer compared through the
decoded table. The CIE personality pointer is compared through its symbol.
There is no code mask or byte placement in this packet.

Test results: Both committed Rust harnesses reproduced twice each in
separate empty Cargo homes and target directories. Six resolved records
are equal. At 0x54011a0 the compiled CFA tail is 72 bytes versus 68.
The four extra trailing DW_CFA_nop bytes are a padding difference under
the comparator's instruction-aware rule. All remaining CFA instructions,
CIE content, resolved personality, LSDA and type data agree. The verifier
keeps this result separate. It rejected 631 mutations, one bit per byte
of each normalized compiler CIE, CFA tail and LSDA. The offline tests
also perturb the index, range, landing pad and personality.

Runtime logs: [Offline verification](offline.log). Reproduce on Linux
x86-64 with Python 3.12.3, a C build toolchain and rustup from the repo root.

```sh
P=research/work-items/RE-008-node115-consensus-high-proposer-unwind
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_high_proposer_unwind_115.py tests/test_unwind_comparison_115.py
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier runs `cargo +1.95.0 rustc --release --offline --locked -- -C link-arg=-Wl,--emit-relocs`
in the order and pivots harnesses. Both use edition 2021, opt-level 3,
ThinLTO, overflow checks and vendored tikv-jemallocator 0.6.0. The pivots
harness fixes one CGU. The scratch function comes from the order harness.

## Limits

These are seven selected Rust core specializations. This does not establish
whole-section identity, the original linker layout, execution of a landing
pad, or equivalence of the complete proposer routine. The event scratch
path at 0x54223a0 still needs an independently matched code body before
the same unwind comparison can extend to it.
