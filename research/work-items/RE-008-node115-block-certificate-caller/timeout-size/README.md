# RE-008 #3926 · Timeout collection size and partial counter stores

Consensus, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 69b900af4ee7baf89b1ca9eebf36d65f99265f65. MIT. From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/timeout-size/check.sh`.
See [offline.log](offline.log) for tool versions, full selected ELF FDEs
(VA, bytes, SHA), direct calls and tests. Only offline Rust probes and
static reads, unchanged locked dependencies.

## Target and change

Previously timeout rows were only serialized. The size caller passes +0x80
at 0x5967445 to 0x4de6670. Zero minus the leading word overflows only for
the signed minimum, selecting +8 and 0x5200810. This tree path counts
the length, adds 20 via 0x58223a0 then uses 0x542c7d0 per value.
The other arm 0x58267a0 walks 104-byte slots, adds 20 inline and sizes
the integer at +24. Both reach 0x5967f70 for eight little-endian words
and a single increment regardless of recovery value. At 0x5822b90 the
251, 65536 and 2^32 boundaries select totals 1/3/5/9. The marker
store precedes the payload overflow check. Counter is at state +16.
New src/node115-certificate-caller/src/size.rs projects those updates
over normalized rows. None denotes reaching the overflow path, with
earlier stores preserved. No claim about the indirect handler returning.

## Results and limits

Debug and release each passed 1821 ring projections (all nine integer
fields wide, 102 bytes per row), 18 tree fixtures (382 rows, independent
wire length minus 65 fixed fixture bytes), 516 remaining-space cases
and five count boundaries through 65536, plus nine caller tests once.
Sibling probes retain corrupt count, cycle and extent controls. The
store oracle distinguishes an atomic wide add from the observed marker
write when room runs out after the marker. FDE selection is bounded.
No ABI, allocation, compiled comparison, mask, registration or gate.
Next trace the enclosing block counter through both certificate forms.
