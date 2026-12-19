# Two epoch_values pretty JSON serializers

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Run `python3 research/work-items/RE-008-i3928-epoch-pretty/verify.py`
at the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. Two offline builds of temporary copies of the
[pretty harness](../RE-008-node115-staking-pretty-json-pair/harness/)
substitute the scalar and map fields of the epoch tracker. The model
uses arrays to test the row sizes. Inner value types remain unknown.

| epoch_values call | serializer | round_to_val entry | row step |
|---|---|---|---|
| 0x4d74b94 | 0x5aeafe0 | 0x508f0a0 | 5 × 16 |
| 0x4d74743 | 0x5aeb300 | 0x509d760 | 32 |

Both [tracker paths](../RE-008-node115-staking-window-destinations/)
use initial_round at +32 through 0x5068480, then round_to_val at +0.
The enclosing code is identical outside placements. Check the caller,
map destination and corresponding stride for each to distinguish them.
The validator pair at 0x5b07650 fails at both lengths (+94 and +128).

478/542 bytes agree directly, including all 470 fixed bytes. Bind each
of the 18 placements including both pairs of object literals and the
panic location at serde_json/src/ser.rs 2022:9. Mutating each byte
in turn must change the comparison or a destination. Only the two
271-byte functions count.
