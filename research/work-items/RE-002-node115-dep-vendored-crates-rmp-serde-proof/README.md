# RE-002 #3929 · rmp-serde map entries in node #115

Linux AMD64, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `0010df541247368a9c7a766b44da5b31c066b551`. Packet only.

## Evidence

Two previously uncatalogued 229-byte FDEs implement the same checked
map-entry pattern. Each receives the one-byte key `g` (RDX points at
0x7da176, ECX = 1) and a value pointer from R14 via R8. These are focused
direct edges, with no claim of exhaustive caller discovery.

|Caller FDE / call VA|Entry FDE|Direct / buffered key writer|Direct / buffered value writer|
|---|---|---|---|
|471f770 / 471f802|41b3300|41c6610 / 41c6610|469d570 / 469d570|
|47245d0 / 4724668|41b5ce0|41c6110 / 41c6610|469d430 / 469d570|

All addresses are hexadecimal. Starting from work/index/node-115-fde.tsv,
verify.py rechecks four actual PC-relative .eh_frame records and decodes
the calls from the enclosing starts. The entries differ at 12 bytes, all
within six disp32 fields (four calls, location LEA and GOT call). This
pairwise comparison measures the two target bodies only.

The catalogue identifies the key writers as rmp write_str (RE-002-node115-rmp-encode-link
and Wave 20) and the value writers as RawMarginTable serializers
(`node115-i3912-ser-rmp0814-469d430` and `-469d570`). Those value matches
are relocation-qualified. Their labels motivate the independently authored
probe. The value schema, field types and writer configurations remain
hypotheses. We do not infer a specific private type solely from this ABI.

The buffered paths test a 32-bit count at +0x20 against UINT32_MAX before
incrementing, once after each successful key or value call. Both overflow
edges converge on the location at 0x6481ff8 and GOT slot 0x64df520.
R_X86_64_RELATIVE resolves the latter to 0x1681da0, which loads the
addition overflow text. The former resolves to encode.rs 525:17, the
`buf.elem_count += 1` in SerializeSeq used by both SerializeMap methods.
Direct success uses the serializer at +0x28 without either increment.

## Provenance and negative result

RE-002-node115-vendor-inventory/inventory.json and RE-002-build-provenance/provenance-115.json
both leave the directory version null. The ELF supplies 27 decode and four
encode location records at six coordinates. The log gives source tokens,
counts and example VAs. All five local src files under src/node-runtime/vendor/rmp-serde-1.3.0
match the MIT crates.io archive byte for byte (checksum in Cargo.lock).
The runtime Cargo.toml uses that path, with serde 1.0.229 and rmp 0.8.15
in its lock. Its stream_msg/replica.rs uses to_vec_named and gossip_config/file.rs
uses from_read_ref. These are reconstruction choices. The probe instead
follows the RE-005 Wave 20 lock for rmp 0.8.14 and serde 1.0.229
(yanked, retained via lock), with rmp-serde 1.3.0. Historical versions,
features, private edits and the original Cargo graph remain open.

The probe's 226-byte SerializeMap::serialize_entry has 11 syntactic paths
against eight in each target. Path digits encode conditional fallthrough
(0) and taken (1). Seven paths agree per entry. On direct key success
the probe rechecks `cmp [r14],r12; jne` (4d3926 and conditional jump).
Both targets skip this check. Target 01 agrees with probe 010 after
excluding those two instructions. Three probe paths beginning 011 have
no counterpart. This is a code generation difference. The evidence
does not establish a reachable behavior change or a fork. One codegen
unit in an exploratory build inlined the entry into a 2720-byte wrapper.
Earlier generic Vec payload probes gave 251 and 244 bytes.

The comparison follows unconditional jumps, preserves branch polarity,
replaces direct calls with key/value roles and the panic sequence with
validated location and overflow roles. Other instructions retain raw bytes.
It covers every decoded entry instruction and treats panic as terminal.
No feasibility analysis, callee equivalence, unwind behavior, linked
placement or whole-ELF equivalence is claimed. Flipping JE to JNE at
entry +0x62 in memory changes five traces per body after the digest
check. Neither entry qualifies for registration or gate credit.

## Offline replay

Run from the repository root with the cached locked crates, Python 3.11+,
Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e).
The verifier builds with cargo +1.95.0 rustc --offline --locked --release
-j2 and -Ccodegen-units=5, ThinLTO and overflow checks. Neither ELF runs.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-rmp-serde-proof
python3 "$p/verify.py" >work/rmp-replay.log
cmp "$p/offline.log" work/rmp-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
