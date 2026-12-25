# RE-011 #3918 | Margin read from logical position rows

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference tree 5bd06cf6ec40dcde29dd57688e24e324adb0bb8d.

## Reproduce

From the root on Linux x86-64 with cached Cargo inputs

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/margin-rows
mkdir -p work
bash "$q/replay.sh" >work/margin-rows.log && diff -u "$q/offline.log" work/margin-rows.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: On the base with only tests/margin_rows.rs added, cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test margin_rows gives before.log. Now the existing 0x080f reader can produce all 128 bytes from rows via src/evm/src/address_reads/margin_rows.rs.
Test results: Three row tests and two existing ABI tests per profile. 2048 deterministic accounts against both deque and tree typed risk representations at each optimization level. The count after each comparison is the number of reference saturation diagnostics. Mutating the oracle offset from 32 to 24 in a scratch copy triggers the product guard.
Runtime logs: offline.log contains hashes, tool versions, bytes, comparisons and negative results. Only reconstructed Rust ran.

ELF VAs, .text file offset VA minus 4096. Both 0x38e3184 and
0x44a949d select DL=1 and CL=1 through slot 0x64e6d20. The
0x3beb980 FDE seeds both outer lanes from +0x48. DL bypasses
the position filter at 0x3bebb13. The deque advances by 72,
key first, then 64 bytes copied to the stack. High multiply and
shift at 0x3bebb56 reduce the key modulo 10000, then the code
loads +32 at stride 96. The call at 0x3bebbaf resolves through
0x64e95d8 to 0x448b800. Table base 0x7cf4cc plus entry one
0x3cbc37b gives 0x448b847. This branch ignores the cap byte.
Signed multiplication, unsigned division and tag-one substitution
feed the four ordered saturating sums. See full bodies in the log.

## Limits

Names and logical order follow the independent MIT risk model
in src/node115-risk-available-margin and the RE-007-node115-margin-folds
and RE-007-node115-position-summary packets. The comparison builds
that model only as an offline oracle. This EVM view accepts logical
rows, including flattened trees, without native pointers. Local
panics for invalid rows do not establish native diagnostics. Logging,
native lookup, other modes and exact compiled identity remain open.
No masks, new registration or gate requested. Next join the first
word to the vault reserve path.
