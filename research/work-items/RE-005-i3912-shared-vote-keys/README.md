# RE-005 #3912 · Shared keys in VoteGlobal MessagePack maps

Linux x86-64 node 115, static only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire allocation, vendored-crates dependency.

The [single-key census](../RE-005-i3912-tagged-vote-rmp/README.md)
looked for a literal in each wrapper. These three 325-byte wrappers
take a pointer in RDX. Their caller at 0x46c3d40 supplies two different
literals per wrapper, each pair with one common length.

| Keys | Table indices | Wrapper | Second entry | Entry bytes |
| --- | --- | --- | --- | ---: |
| iii / ppp | 102 / 109 | 0x4726aa0 | 0x41b4fd0 | 661 |
| xx / ww | 71 / 70 | 0x471e980 | 0x41b5fb0 | 631 |
| n / p | 12 / 14 | 0x47249c0 | 0x41b8a00 | 631 |

For each pair the second arm jumps to the first arm immediately after
its key load. Both advance the payload by eight bytes. The verifier
decodes the signed dispatch entries at 0x7d7904 and the common call
sequence, then checks the jump to 0x46c6170. In the unlinked Rust
dispatcher it follows the second key's branch to the first key's
relocation and identifies the function from the call relocation.
The wrapper passes the length in ECX and forwards the key to the
second entry. Another compiled one-byte wrapper passes the parent
comparison for n / p but leads to a 661-byte writer. The selected
631-byte writer matches all non-field positions. Both entry functions
are checked for each pair. No original element type is inferred.

The helper destinations for map length and end are inherited from the
earlier dispatcher analysis. Their implementations are outside this
comparison. Both allocator edges resolve to 0x64df4a0. The resume stub
resolves through JUMP_SLOT to _Unwind_Resume. The exception tables agree
on cleanup +286 for [114,161). The target has an additional no-handler
entry for [0,114). No exception metadata coverage is claimed.

## Offline replay

Use Rust 1.95.0 with x86_64-unknown-linux-gnu and Capstone 5.0.7 from
the repository root. The original locked two-unit harness applies
inline(never) to write_map_len in a scratch rmp copy and uses LLVM
argument promotion. Those choices were target-informed. The archive
contains untouched unplaced compiler sections.

```sh
p=research/work-items/RE-005-i3912-shared-vote-keys
python3 "$p/verify.py" | cmp - "$p/offline.log"
python3 -m unittest discover -s tests -p test_shared_vote_keys_115.py
python3 tools/byte_window_overlaps.py
```

Three complete windows, zero raw-equal, three relocation-qualified
only and zero unmatched. Of 975 bytes, 891 match raw and all 891
non-field bytes match. The 21 fields come from compiler relocations.
Each single-position mutation fails comparison or destination checks.
Six arms count once per shared wrapper. No first-party or gate change.
