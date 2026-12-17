# RE-010 #3914 · Main agent value in l1-shared

Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6aca1fa61b1670d3cccded2306cab3b8c9ebf16a.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/main-value/replay.sh`.
offline.log records the offline build, tools, hashes, full FDE extents
and selected instructions with bytes at ELF VAs (.text offset VA minus 4096).

## Observations

The user pair calls 0x1f5c340 at 0x1dd6bae. The positional reader calls
0x22a9510 first and 0x1e3e180 second. The empty first lookahead sets
EBP to zero but still requires the address on the next lookahead.
The optional visitor consumes null or forwards to the same 0x1e3e040
as removal-clock. A zero packed date suffices for absence. Other payload
words may be uninitialized and are excluded.

Object comparisons give a/address and v/validUntil. Both names in each
group share a presence check before colon processing. A successful clock
read sets the presence flag even for null at 0x1f5c533. At object end
0x1f5c967 rejects missing address and 0x1f5c978 defaults absent expiry.
0x1f5c6fb handles ignored values. Both openers guard depth in mode zero.

## Comparison

Previously opaque, now sequence/pending/main_agent.rs returns an address,
optional three clock words and prefix extent. The independent release
probe agrees on 7,641 cases including all 400 year flags (file offset
0x46be3b), both orders, escaped names and broken delimiters. The final
JSON counts results distinguishable under reversed tuple order, dropped
leap second and accepting another expiry after null. Both profiles passed
25 tests and the reverse-map replay passed. Only reconstructed Rust runs.
This is a static semantic oracle. No compiler byte match, mask, relocation
closure, runtime claim or gate requested. Unknown values use a callback,
errors collapse to None and native cleanup is unresolved. Next join
the outer user map and test duplicate handling through both parents.
