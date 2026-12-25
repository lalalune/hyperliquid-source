# RE-012: serde_json::to_vec::<serde_json::Value> (node #115 0x1576a40)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only: the harness is compiled, never run.

## Result

| Function | Bytes | Raw equal | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x1576a40 `serde_json::to_vec::<serde_json::Value>` | 657 | 585 | 581 of 581 equal | 19 | equal |

Published-crate code (serde_json 1.0.154 with `preserve_order`, `raw_value`, `unbounded_depth`; serde 1.0.229;
indexmap 2.7.1), registered as `vendored-crates` under the foundation component, whose signed artifact download
(RE-012-i3912-signed-indexed-download) is the only caller: 0x1585e0e, 0x15867c2, 0x1587192, 0x1587b8e (the four
download instances) and 0x158dd62. It hashes `hvs` written out again as JSON.

## What decides the bytes

The signed-download harness instantiates the same function, but there it is 593 bytes: the string arm calls
`format_escaped_str` out of line and converts its io error. In #115 `format_escaped_str` is inlined (the opening
quote is stored straight into the fresh 128-byte Vec, then 0x159cbe0 `format_escaped_str_contents` is called, then the
closing quote is pushed with a reserve), and `format_escaped_str_contents` stays a function of its own with 19
callers in #115. In the signed-download crate it has a single caller and is folded into `format_escaped_str`.

[harness/src/main.rs](harness/src/main.rs) gives `format_escaped_str_contents` a second user (a value written with
`collect_str`) in the same crate. With that, an ordinary `cargo rustc --release` (Rust 1.95.0, ThinLTO, 16 units,
overflow checks, jemalloc) emits 657 bytes equal outside the relocation fields. The company function is a build device,
not a claim about the node's source.

## Check

[check.py](check.py) is the signed-download checker reduced to this one function. It compares every byte outside the
relocation fields and the complete unwind record, and resolves every field: callees by one address each, the jump
table arm by arm, the panic Location by file, line and column, and the text constants by content. For the four text
constants it compares only the bytes the code uses (`null` 4, `true` 4, `false` 5, the unreachable-code message
0x28), because the linker merges literal tails differently (the harness has `truenull`, the node `trueTERM`).
Seventeen controls (flipped fixed bytes, swapped callees, altered constants, Location and jump table) are all rejected.
4 of the 7 callees compiled here are equal to the node body outside their fields; collect_seq (285 here, 287 in #115),
SerializeMap::serialize_entry (395, 398) and Number::serialize (414, 278) differ and are not claimed here.
[offline.log](offline.log) holds the commands and their output: a fresh build and a replay.
