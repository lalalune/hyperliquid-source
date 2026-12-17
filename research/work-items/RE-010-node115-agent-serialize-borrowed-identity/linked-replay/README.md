# RE-010 · #3914 · MainAgent and ExtraAgent linked replay

Linux x86-64 node #115
*a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301*.
Base *4c33ea3479e533b46592cb5b0483d155f1b6d9bc*. Static checks only.
Neither linked probe nor the captured node was executed.

The borrowed and struct-map Vec verifiers each rejected `records.json` after
two matching clean builds. Fresh calls moved within the existing direct
rel32 fields. The raw offsets that now happen to match #115 are +177
in borrowed MainAgent and +71 in ExtraAgent. The Vec raw count and
difference positions are unchanged despite its new source hash.

| #115 FDE | Original raw equal | Fresh raw equal | Outside original masks | Changed source bytes (decimal, relative) |
| --- | ---: | ---: | ---: | --- |
| 0x3be8ff0..0x3be9161 | 329/369 | 330/369 | 329/329 | 58,59,100,101,177,178 |
| 0x3be97d0..0x3be99aa | 427/474 | 428/474 | 422/422 | 71,72,113,114,271,272 |
| 0x3be8dd0..0x3be8ff0 | 512/544 | 512/544 | 504/504 | 58,59,198,199,328,329 |

Both borrowed windows have displacement deltas of +592, -592 and -1072
to write_map_len, write_array_len and serialize_newtype_struct respectively.
The Vec deltas are +368, +624 and -656 to write_map_len,
serialize_newtype_struct and write_str. The original linked ELFs are
unavailable. Their absolute probe addresses and helper bytes remain unknown.
In the two stored borrowed bodies, offset + 4 + signed rel32 for each
common destination differs by 768 across windows, including the shared
literal and GOT references. The fresh selected functions at 0x306b0 and
0x309b0 have that same spacing and resolve to common helpers. The second
369-byte candidate must also pass all original instance checks.

The verifier checks the stored body and report against the existing
registry digests. It repeats both source-to-#115 comparisons and also
compares the linked source bodies to each other using only their direct
E8 fields. The GOT and literal displacements must remain byte-identical
between probe generations. Both fresh builds must agree on the selected
bytes, linked call addresses, full symbols and instance counts or sizes.
A call must land at a function symbol with the expected complete Rust path
and a 16-hex-digit Rust hash. Moved calls also have to match the probe
symbol sizes measured in replay.log. These distinguish several same-path
instances. A shared target must resolve to the same probe callee across
the two selected borrowed windows.

The verifier reconstitutes the complete original JSON, deriving the
source digest, raw count and raw offsets from the original body. Every
other field must reproduce unchanged, including all 33 masks, FDEs,
callers, toolchain details and the 15/17/16 original negative counts.
The separate fresh_replay output retains fresh SHA-256 values, raw
statistics, difference positions and named links. No coverage or helper
equivalence is added. Another same-path, same-size implementation across
both callers cannot be distinguished by these link checks alone.

## Offline replay from the repository root

The two locked manifests were fetched first. With their dependencies cached,
run the following using Rust 1.95.0 and the repository Python prerequisites.

~~~sh
export CARGO_NET_OFFLINE=true PYTHONDONTWRITEBYTECODE=1
a=research/work-items/RE-010-node115-agent-serialize-borrowed-identity
b=research/work-items/RE-010-node115-main-agent-serialize-identity
python3 -B "$a/verify.py" --controls
python3 -B "$b/verify.py" --controls
python3 -B "$a/linked-replay/controls.py"
python3 -B -m unittest discover -s tests -p 'test_l1_shared_agent_serialize_borrowed_115.py' -v
python3 -B -m unittest discover -s tests -p 'test_l1_shared_main_agent_serialize_115.py' -v
~~~

The nested controls also accept a scratch directory to reuse two Cargo
target directories. They still invoke locked offline builds and decode
the resulting ELFs. The 59 rejection cases include all 33 original
operands with hashes and raw statistics recomputed, out-of-field changes,
wrong call paths, other same-name compiler instances, altered report fields
and corrupt copies of each registry-pinned file. The log preserves the
original exceptions under a report-capture wrapper with workspace paths
abbreviated, followed by independent offline probe results.
