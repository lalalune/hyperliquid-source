# RE-005 #3912 | Noop native record to Agent fields

Worker part-action-wire-08, action-wire. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base e4a078f0bd422f115df4fd7b61a39d9c4eeefadc plus the submitted diff.
Boat may integrate newer main commits between calls. The submission identifies
the exact retested commit.

## Evidence

- Change types: non-ui
- Proof of change: The existing typed constructor cannot express noncanonical
  option fields, truncated native records or the selector. The new safe
  `native_preimage` reads only the selected fields and `agent_fields` projects
  the string byte, digest and 64-bit constant after successful serialization.
  The original preimage and digest implementation remains unchanged.
- Runtime logs: [comparison.log](comparison.log) records raw static instructions,
  FDE hashes, negative controls and input/output samples. [tests.txt](tests.txt)
  includes exact offline commands, toolchain and test output.
- Test results: 7 library integration tests and 1 adapter integration test pass
  in both profiles. Formatting and Clippy pass. Replay from repository root
  with Capstone 5.0.7 and pyelftools 0.32 using the commands below.

```sh
p=research/work-items/RE-005-node115-part-action-wire-08-proof
mkdir -p work
python3 "$p/verify.py" > work/replay08
cmp "$p/comparison.log" work/replay08
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and comparison

The verifier parses four actual .eh_frame entries at the indexed VAs, decodes
each extent and checks internal direct jump destinations against instruction
starts. Calls at 36aae0d and 36aaf2a reach 36aa9a0. Both callers then call
46e1cb0. The call at 36aa9f6 reaches 36b1600 where native 0x86 selects
table slot zero at 799f5c. Its signed offset lands at 36b162a with RIP-relative
type and noop literals. The map framing and successful digest path rely on
RE-001-node115-noop-preimage. RE-005-node115-rmp-signable-layout previously
described the suffix and result. This is a new executable composition and
independent width challenge of those findings.

RCX saved in R15 supplies the swapped nonce at +16. The byte at +24 must
equal one to take the 16+4 byte copy at +25. Both arms test a dword at +0
against one before appending zero and the swapped qword at +8. Thus 0x101
suppresses expiry despite its low byte. Conversely 36aac32 tests BPL after
saving EDX in EBP. 0xffffff03 selects 0x62 minus one. The one-byte allocation
pointer goes at +8, length at +16, digest halves at +24/+40 and 0x539 at +56.
Field names are inferred. Remaining storage, including zero stores beyond
+56, is outside the projection.

The verifier builds the real crate and runs only an owned Rust probe. It
uses checked operands to form expected payloads and result constants.
64 retained OpenSSL-checked payload/digest pairs times four selectors plus
256 vault tags times seven expiry tags yield 2,048 rows. It rejects five
modified instruction buffers after digest verification, flipping each option
branch and separately changing selector and result constants. Native tests
also cover all 11,776 tag/length pairs and an asymmetric unaligned address.
The slice minima 25 and 45 and None on truncation are safe reader choices.
They do not establish native allocation sizes, malformed enum reachability
or native rejection behavior.

The sole path dependency is the local permutation adapter compiling
src/node115-sponge-permutation/lib.rs. Its separate test includes the frozen
full-state test from that crate. No dependency changes. The seed list is
empty. The catalogue already registers these four bodies. No new byte
registration, compiler identity, full CFG recovery, outer hash, signing,
target execution or gate change is claimed. No normalization masks used.

An initial attempt to export the adapter directly failed make verify with
`Packet file digest mismatch: src/node115-noop-preimage/src/lib.rs`.
RE-001-node115-noop-preimage pins both lib.rs and Cargo.toml. The final
adapter lives in src/node115-noop-preimage/src/native.rs, included by path
from the integration test and probe. Library re-export remains pending.
