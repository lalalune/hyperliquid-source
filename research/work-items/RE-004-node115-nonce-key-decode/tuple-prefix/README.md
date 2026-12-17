# RE-010 #3914 · Present nonce tuple

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on l1-shared base 13b9d7a74d7f8dbc8e02fc32ec815e673390209f.
From repository root run
`bash research/work-items/RE-004-node115-nonce-key-decode/tuple-prefix/replay.sh`.
The log records tool versions, sources, selected ELF VA bytes and readelf FDEs.
Only independent Rust runs. The target .text VA exceeds file offset by 4096.

## Evidence

Previously the quoted key and ordered list were separate parsers. The optional
tuple feature in src/node115-nonce-key-decode joins them at the present-item
branch of 0x1ddf3b0. The helper at 0x1dbe700 checks ] before firstness and
checks comma on continuation. A close after the comma takes its error path.
0x1ddf50d calls the fixed key reader. After the second presence check
0x1ddf606 calls 0x2923da0, which calls 0x1e29f50. This supports using
node115-nonce-text and its ring dependency. The closer at 0x1ddf548
runs after ordering and its failure blocks success. Only the initialized
20 key bytes and logical values are returned, excluding native padding.

## Results and limitations

The log checks six direct edges, both mode guards and their decrement paths.
On a complete [key,[0,1]] fixture, all 65536 mode/depth pairs agree with
the static projection. With mode zero, depths 0 and 1 stop at tuple entry,
2 reaches list depth 1, and 3 succeeds. Flipping either mode immediate in
the projection yields five or three differences. Nine debug and release
tests include short tuples, precedence, overflow, escaped key and suffix.
The parent verifier checks the key path. The provider proof in
RE-001-node115-nonce-text-provider/PROOF.md supplies the ordinary call,
allocation and nonzero error premises. Its older tooling hash check is
outside this replay. Invalid inputs project rejection or a failure site,
without native error ownership, cursor or depth after failure. No target
execution, ABI, compiled comparison, normalization, registration or gate.
Next resolve caller sequence handling above the present-item branch.
