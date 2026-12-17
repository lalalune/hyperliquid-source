# RE-005 #3907 · Five sequence record prefixes on node #115

Serialization, part-serialization-06. Linux x86-64 ELF virtual addresses.
Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT addition to src/node115-octet-record-encoder/src/sequence_prefix.rs.
Source baseline 9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512.

## Evidence

Change types: non-ui

Test results: Run from checkout root with work/index/node-115-fde.tsv present.

```sh
make doctor
make verify
p=research/work-items/RE-005-node115-part-serialization-06-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes tool versions, exact locked Rust commands,
selected instruction bytes, xrefs, mutation and output samples. Test elapsed
time varies. Only repository Rust and the new probe execute.

Proof of change: The existing record API required preselected values.
RE-005-octet-record-encoder-115 treated another parent at 0x5822c50.
RE-005-node115-whole-serialization-proof compared the sequence writer with
helper stubs. This adds a safe initialized snapshot projection and tests the
actual record functions across the caller boundary. The crate links sibling
node115-varint-size-state and node115-varint-buffer-writer via Cargo.lock.
The nested counter adapter and scalar snapshot are outside that graph.
src/probe.rs exercises allocation refusal separately. This probe links the
library directly and exercises successful writes.

## Observations

0x5823210 calls size at 0x58232a9 and writer at 0x58233c9 with 376-byte steps.
The verifier reads actual signed PC-relative FDE starts and lengths using
index offsets, decodes each complete range with Capstone x86-64 detail,
and checks local direct jump boundaries. It resolves selected signed table
entries at 0x935b00 and 0x935adc and tracks XMM transfers by stack destination.
Each size tag dword passed to 0x58220e0 matches the writer's immediate byte.

| Tag | Element words start | Trailer | Size call | Write call |
|---|---|---|---|---|
|0|0x130|0x170|0x581dcd8|0x581d40b|
|2|0x68|0xa8|0x581ddfa|0x581d52f|
|3|0xa0|0xe0|0x581deaf|0x581d5d3|
|5|0xb0|0xf0|0x581dff2|0x581d751|
|6|8|0x48|0x581e094|0x581d7f4|

Tag 6 loads the high half first. Stack offsets recover ascending word order.
The temporary ends with a pointer to the trailer. The two owners call
0x5822b90 and 0x5822910 eight times respectively. The writer dereferences
the pointer once at 0x59682cc. Changing the displacement at 0x581d7c1
from 0x28 to 0x38 on a private copy duplicates one lane and fails layout
validation even though decoding still succeeds.

## Inference and limits

The selector maps nonnegative signed first words to slot zero and negative
words to one plus their low 63 bits. sequence_prefix supports the
five immediate cases above. None is a local API choice for other branches
and invalid indices. No native invalid-input response is inferred.
The independent Python wire expectation applies the previously established
minimal little-endian scalar rules to target-derived offsets. Six supported
keys times 256 trailers produced 1,536 matching prefixes (10 through 74
bytes including tag, with rotated threshold values and minimum/maximum
fixtures). Six other keys produced 1,536 unsupported results. Three existing
Rust tests passed. These are static comparisons against a decoded model.
No pointer ownership, suffix behavior, whole CFG reachability, compiler
identity, new registrable window, relocation mask or gate credit is claimed.
Next follow the distinct suffix calls after successful record returns.

## Integration boundary

The initial inherent method failed make verify because the earlier octet
packet pins src/lib.rs by digest. Restored that file unchanged. The probe
imports the new module by path and links the existing Cargo library. The
module is reusable source, currently outside the default library exports.
