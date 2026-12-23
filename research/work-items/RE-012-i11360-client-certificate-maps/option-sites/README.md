# RE-012 #11360 | ClientBlocks option errors through the RPC boundary

Component node, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Cross-module
analysis only. Does the same malformed byte identify its field after decoding?

## Evidence

Change types: non-ui

Proof of change: The parent packet stopped at valid optional fields.
Its interpreter refused the two cleanup calls at 0x59d62be and 0x4fb7b1e.
Allowing their authenticated FDE entries 0x59532f0 and 0x4f34080 in this
replay exposes the actual response error for three distinct positions.
The existing metered Rust API loses the specific type in all nine invalid
cases. No runtime source was changed.

Test results: [offline.log](offline.log) compares 21 synthetic replies with
the locked Rust reader. All charges, remaining lengths and projected results
agree. Six valid reads also re-encode exactly through the interpreted writer.
Nine invalid tags retain only the tag in Rust, three missing bytes report
short input and three underfunded reads fail before consuming the tag.

Runtime logs: [vectors.tsv](vectors.tsv) retains full input, budget, debit,
suffix length, result and writer bytes. [native.txt](native.txt) contains
ELF VAs, full half-open FDE hashes, selected visited instructions and data.
The RPC entry pair is 0x5aac7c0 and 0x5aaa810. See the parent packet for
caller chain, allocation and copy models.

| Position | Zero-based offset | Charge including tag | Native type parameter |
|---|---:|---:|---|
| Proof following ordinary QC | 74 | 206 | node::consensus::client_block::CommitProof |
| Additional QC following timeout | 76 | 222 | node::consensus::types::Qc |
| Additional QC in proof header | 148 | 412 | node::consensus::types::Qc |

At 0x4fb7955..0x4fb799e the reader increments the charge, checks
availability and consumes a single octet. One calls 0x4fbb010, whose
0x4fbb0af reaches 0x59d5ea0 again. The timeout branch calls 0x4e05180
at 0x59d6275. The type names are adjacent at 0x917411 and 0x917451.
Both errors use range 0..1 at 0x451270. Corrupting a tag to fb 00 00
reports 251 with two bytes left. Lowering the exact budget by one on
02 73 leaves both bytes even though the debit advances.

## Implementation and comparison

At this revision src/node115-client-block-success/src/lib.rs option_tag
stores FrameError::InvalidOption with the name. decode_payload_prefix_metered
returns only Error::InvalidOption(u8). src/node-runtime/src/gossip_rpc.rs
client_payload_error consequently uses its generic fallback. The same
returned tag cannot distinguish these sites. A runtime owner could expose
the saved frame error on the metered path and map it to UnexpectedVariant.
Do not apply that mapping to the following attachment count.

## Reproduce

From repository root with Python 3.12.3 and Rust 1.95.0 (59807616e),
Linux x86-64, Cargo offline locked dev profile. The shell script compiles
only an stdin analysis probe against the unchanged library in work/i11360.

```sh
set -o pipefail
p=research/work-items/RE-012-i11360-client-certificate-maps/option-sites
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" | diff -u "$p/offline.log" -
```

## Results and limitations

The Rust comparison measures the error projection and successful counts,
not native formatting, ABI or compiler bytes. No masks or registrations.
Only selected paths with empty votes, no allocation failures or real peers.
No captured execution, sockets, verification of signatures or progress gate.
Next measure attachment reservation, short hash and blob errors after these tags.
