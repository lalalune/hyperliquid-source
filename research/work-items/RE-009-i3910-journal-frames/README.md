# RE-009 #3910 · Slot and contract journal JSON at 0x38dcca0 and 0x38dc850

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1cec0bfc7b. What does the optional writer receive from the
[table stores](../RE-009-i3923-abci-lthash-stores/README.md)? Static ELF
virtual addresses, ends exclusive. No target execution.

## Evidence

* The 2021-byte store at 0x3d49270 calls 0x452a5c0 at 0x3d49660.
  The 477-byte [rotating writer](../RE-012-node115-abci-latency-record/README.md)
  calls 0x38dcca0 at 0x452a6fc. This connects a specific storage table
  to a nested bracket case beyond the [single bracket census](../RE-008-line-framer-census-115/README.md).
* FDE 0x121f1a4 spans 0x38dcca0..0x38dd124. At 0x38dccba the initial
  capacity is 128. The 16-bit store at 0x38dcce6 emits two opening
  brackets. The first call uses row+32 with the [address serializer](../RE-011-i3924-eth-rpc-json-writers/README.md)
  at 0x3d40850. The next argument comes from row+0, the last through
  the pointer at row+56. Each uses the same LowerHex callback 0x43be570,
  264-byte formatting buffer with alignment eight, fmt::write slot
  0x64df6f0 and escaped string routine 0x46705e0. The four bytes at
  0x38dce18 put null between the nested key and the last value.
* Success appends LF at 0x38dcf66 and calls 0x14c37f0 at 0x38dcf7c.
  The timestamp is passed separately. The error path frees partial
  storage and releases the JSON error without that call. No conclusion
  about disk durability or every caller of the rotation logic.

* The 1916-byte contract store calls 0x452a3e0 at 0x3d48e40.
  The E8 at 0x452a51c leads to 0x38dc850..0x38dcc9d (FDE 0x121f160).
  This time the first bracket is single and 0x38dc8a4 calls the B256
  writer. The null store at 0x38dc8f3 precedes the value pointer
  fetch from row+32. Compare 0x38dc928..0x38dc95d with the
  [MessagePack encoder](../RE-009-i3910-contract-encoder/README.md).
  The same +80/+64 bounds check, clone through slot zero, static
  table 0x648c7d0, original length and drop at +32 appear here.
  Calls to 0x4592490 and 0x46705e0 support prefixed hex and JSON
  escaping. The success path adds LF and calls 0x14c37f0 at 0x38dcaea.
  Thus this write is consistent with a three-element array containing
  a hash string, null and a code string, with no analysis padding.

## Implementation and comparison

[frame.rs](frame.rs) derives serialization for a tuple struct with
address then U256. This independently supports the physical order in
[the map search](../RE-009-i3910-slot-tree/README.md). A Rust tuple
instead gives 1159 bytes and uses the address at zero and the integer
at +24. Unit models the null field. Its original type remains unknown.
The journal line has the inferred shape
`[["0x…address…","0x…slot…"],null,"0x…value…"]` followed by LF.

A first build with push in the frame body emitted a single reserve
symbol for two distinct destinations, despite matching all unmasked
bytes. [lf.rs](lf.rs) separates the newline operation at the crate
boundary. ThinLTO inlines it and preserves a second reserve symbol.
The checker rejects a split binding of any one symbol. For slots six calls reach
0x43bd910, and the newline reserve at 0x38dd0bd reaches 0x14cac50.
The two 142-byte helpers compare separately and call 0x43bd550 and
0x14cab60 respectively. This compiler context is sufficient, and
does not establish the original crate graph.

Two new first-party windows, zero raw-equal. [bodies.bin](bodies.bin)
contains consecutive slot and contract compiler bodies. [census.json](census.json) records the
STT_FUNC and FDE comparisons and the 32 slot and 26 contract four-byte PC32, PLT32 or GOTPCREL
fields and raw differences. Slots agree 1039/1156 raw and 1028/1028 outside fields.
Contracts agree 1006/1101 raw and 997/997 outside fields.
Each zero operand receives its recorded destination minus four minus
field VA. Each mask has a unique indexed FDE match. CFI and personality
agree, allowing four trailing zero CFI padding bytes for contracts.
The LSDA matches cover 40 bytes at 0x2d0d9c and 88 at 0x2d0d44.
Controls reject truncation,
a one-byte shift, a flip at every placed position and all 58 individual
destination shifts.

The two tables at 0x6482608 and 0x6487728 agree in fixed bytes.
The four ABS64 method slots correspond to the target RELATIVE pointers.
Their four method bodies and the 710-byte escaped string helper also
agree after placement. The format descriptor and unwrap message match.
The ruint Location agrees at support/serde.rs line 48 column 10.
The path prefix and length differ. No additional credit for supporting
comparisons. The build leaves address serialization, LowerHex, I/O
error cleanup and record handoff at 5/729, 431/428, 170/206 and 6/171
bytes respectively. Those are full candidate/target sizes. Two short
bodies are forwarding wrappers. For contracts the corresponding hash,
hex, I/O drop, handoff and panic formatter extents are 109/239,
171/387, 170/206, 6/171 and 164/421. The five static Bytes methods
match again and use the same bytes.rs bounds Location coordinates.
Neither the nonempty vtable population nor the original path prefix
is established. Previous separate registry entries
cover the target functions.

## Reproduce

Run from the repository root on Linux x86-64 with cached dependencies,
rustc 1.95.0, GNU ar and nm 2.42, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. [build.sh](build.sh) uses locked node115-base and
table-delete dependencies and the existing reward serialization
harness with its serde_json 1.0.154 control lock. Shared output allows
serde_core 1.0.230 with rc. Frame flags include opt-level 3, 16 CGUs,
ThinLTO, overflow checks and inline thresholds 260 for slot and 160
for contract. Like the earlier decoder, the build selects bytes 1.11.1
offline and verifies the resulting lock digest. Each specialization
is compiled separately.

```sh
set -eu
p=research/work-items/RE-009-i3910-journal-frames
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in b c; do
    bash "$p/build.sh" work/both31$i
    python3 -B "$p/census.py" work/both31$i >work/both31$i.replay
    cmp "$p/offline.log" work/both31$i.replay
done
```

Two fresh builds reproduced [offline.log](offline.log). Three tests per build
check offsets and write synthetic records under work, covering zero,
multi-digit and maximum U256, growth beyond 128 bytes, exact framing,
an encoder failure, empty code, truncated PUSH32 and 129-byte code. Initial recording used --write. Registration
uses --register then make catalogue.

## Limits

No gate change. The helper comparisons do not recursively close data,
unwind or call targets inside those functions. The production linkage,
writer selection, full storage denominator and dynamic state remain
open. Next compare the compact account frame at 0x38dd130.
