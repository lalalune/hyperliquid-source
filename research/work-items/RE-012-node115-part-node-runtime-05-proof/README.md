# RE-012 #3927, node-runtime-05, chain option callback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline log collected on ee38fbde8dec62a8a014d28f7267553dfddc16a7 with this change.
The base crate lacks a chain validator. Its lib.rs implements decimal and
Boolean diagnostics plus whole-input IPv4 through the sole Cargo dependency,
node115-host-ip-gates. tests/node_ip.rs checks that reader integration.
This change adds validate_chain and tests/chain.rs without new dependencies.

## Observations

The seed catalogue is empty. The verifier reads both .eh_frame records
directly using the pinned ELF's section mappings and checks complete linear
decodes. In 0x564d700..0x564df8c, 0x564d9a0 references the five bytes
`chain` at 0x92a7be. The pointer and length go to rsp+0x1e0 and +0x1e8.
0x564da2c loads 0x64aac08 into rax for the store at rsp+0x118.
0x564def1 repeats the table reference in cleanup. RELATIVE slots +32
and +40 both point at 0x564df90. This supports the chain callback
interpretation without establishing which slot clap invokes.

In 0x564df90..0x564e0e9, lengths other than 5 and 7 go to 0x564e00f.
The five-byte path combines a dword and byte comparison. Each seven-byte
test ORs XOR differences at offsets 0 and 3, so byte 3 must satisfy both.
Equality reaches the high-bit marker store at 0x564e09d via the local
jump or one of three equal branches. The last mismatch falls through.
Failure copies two overlapping 16-byte chunks from 0x94a8e6 and 0x94a8dc
to offsets 10 and 0 and adds 26 to the length. See offline.log for
the extracted words, diagnostic, xrefs, instructions and Rust output.

## Replay from repository root

```sh
p=research/work-items/RE-012-node115-part-node-runtime-05-proof
s=src/node115-cli-validators
make doctor
make verify
python3 "$p/verify.py"
CARGO_TARGET_DIR=work/r5cargo cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
rustfmt +1.95.0 --edition 2021 --check "$s/src/lib.rs" "$s/tests/chain.rs" "$p/probe.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier links probe.rs against the actual offline Cargo build. It
compares 4 positive cases, empty input, 16 boundary/case edits and 6,630
single-byte substitutions to the static decision tree. Some byte edits
exceed UTF-8 CLI inputs. Flipping bit zero at 0x564dfd2 in a private
buffer breaks the Sandbox overlap and must fail extraction.

Success as unit and failure as borrowed text are API interpretations.
Native allocation, cleanup, other options and full dispatch remain outside
the comparison. No target execution or new byte credit. The callback is
already registered by RE-012-i3927-hl-node-cli-validators-and-opts.
