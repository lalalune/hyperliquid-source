# RE-007 #3916 · MarginTable MessagePack Vec writer at 0x38b60e0

Component risk, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 01dcb2d409. One previously unregistered FDE, **unmatched**.
Does the second copy call the same tier writer and share the cleanup
layout of [the earlier comparison](../RE-007-i3916-risk-table-writer-cfg/)?

## Replay

Run from the root with Rust 1.95.0, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. Only Rust tests run. The node is static input.

```sh
p=research/work-items/RE-007-risk-margin-vec-writer
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --lib --manifest-path src/node115-risk-margin-table-serde/Cargo.toml --target-dir work/r7test -j3
objdump -dw -Mintel --start-address=0x38b60e0 --stop-address=0x38b65cf artifacts/node/115/hl-node
```

Initial export adds `--write` to the verifier. Register with
`python3 "$p/register.py"` then `make catalogue`. The verifier reuses the
earlier packet's build, lower-copy control-flow checks and ELF reader.
It builds [the MIT Rust implementation](../../../src/node115-risk-margin-table-serde/)
twice with separate empty Cargo homes and target directories using its lock,
16 CGUs, ThinLTO, opt-level 3 and overflow checks. See [offline.log](offline.log)
for the rustc version, flags, raw target bytes, hashes and controls.
[writer.bin](writer.bin) is the complete unchanged Rust object function.

## Evidence

All addresses are ELF VAs. The FDE [0x38b60e0,0x38b65cf) maps to file
[0x38b50e0,0x38b55cf). The pair writer at 0x41c4830 calls it at 0x41c4901.
At 0x38b6354 it calls 0x4143450, whose four calls at 0x4143518, 0x4143549,
0x414364d and 0x414367b reach the [registered tier writer](../RE-007-i3916-risk-margin-table-serde-wave2/)
at 0x38b66d0. The lower copy uses 0x224a250 and 0x274f300. The two
outer writers agree at all 1,159 bytes outside the 26 corresponding
operands. The verifier checks each actual destination, including the
0x646f278 BTreeMap Location at map.rs 306:46, the common 16-byte
`collateral_token` literal, GOT entries and unwind import. The inferred
role follows the tier call chain and serialization of description,
margin_tiers and collateral_token. The helper names remain inferred.

## Comparison and limits

The previous packet measured only 0x274e900. This registration counts
only 0x38b60e0. The equal-length 1,263-byte Rust candidate has 1,089 raw
equal bytes and 1,074/1,167 equal outside **24** aligned four-byte RELAs.
[records.json](records.json) preserves all 26 bindings and the differing
offsets. The two deallocation fields at Rust +827/+858 occur at node
+803/+834. Both stay unmasked. At +651 the tier failure branches to Rust
+795 versus node +859. The node puts this error copy after the return
and lets the description failure fall through to cleanup. The lower
packet's branch and straight-line checks transfer because the target
copies differ only in the verified operands. No bytes are rearranged.
All 26 destination corruptions, three changed branches, one altered
error load and a truncated extent are rejected.

A third clean build preserves its object for EH checks. Its writer body
agrees with both previous builds. The complete 44-byte LSDA matches both
node tables at 0x233098 and 0x2cfe10, including the seven ULEB128 call-site
records. The first four bytes ff ff 01 28 omit the base and type tables
and give a 40-byte call-site table. GNU readelf -wF reports the same CFA
and saved-register rules across 16 rows. Rows 9 through 16 begin 24 bytes
later in the rebuild, consistent with the return moving from +838 to
+862. These are real unwind PC differences.

One selected FDE, zero raw or relocation-qualified matches. No gate change.
The helper implementations, full data layout, possible vtables outside
the window, raw CFI encoding, personality binding and whole-program link remain open. Next
isolate the code-generation conditions that select the description failure
as the fallthrough predecessor of the shared deallocation block.
