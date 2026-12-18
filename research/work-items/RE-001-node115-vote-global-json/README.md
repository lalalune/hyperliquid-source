# RE-001 #3929 · VoteGlobalAction in indented JSON

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6fbce5931b. Static only. One previously unattributed S3 FDE
0x28f20d0..0x28f3eae. Component action-wire.

## Evidence

RE-002-i3929-p12-vote-action-pretty-json matched the child writers
and recorded a negative for the enum. Here the complete enum writer
matches. Its two caller edges at 0x25644ed in 0x25641d0 (map) and
0x2899472 in 0x28992c0 (N/Q record) are re-decoded in their FDEs.
The latter edge also appears in RE-008-node115-consensus-tagged-fields.
The dispatcher at 0x28f20db subtracts 20, substitutes case 77 on
underflow and indexes 0x5fcce4. Every signed offset selects the same
instruction within the writer as its compiled counterpart. All 114
entries and all 128 literal references agree. Together with the
variant-specific calls this identifies the first-party enum. Neither
generic helpers nor the copies at 0x46b9320 and 0x53bda70 are counted.

## Probe and controls

The patches adapt the P12 MIT harness in a temporary directory. They
exercise a second OutcomeDeployOperation caller and retain field
serializers in the enum's codegen unit. Reference passing matters.
For example RR at 0x28f2279 and kk at 0x28f2abe pass the address at
+8 into the shared path at 0x28f2ac9. Value and Label model out-of-line
number and text serialization. Separate gg.s and tt.r from uu.m as in
RE-001-node115-vote-global-rmp-pair. Preserve the P12 yy.a word at +8
and v and e at +16 and +17, visible at 0x28f3a8c..0x28f3adf.
An Address trial in yy shifted those offsets. Leaving JJ unwrapped
produced 7644 bytes and a dword load at 0x28f25c0. Retaining the
ModeWire serializer produces the observed pointer adjustment and
mov rsi,rbx at 0x28f25c7. Wrapper names, field types and original
compilation settings remain inferences.

Two independent rustc runs produce the same complete 7646-byte symbol.
6540 bytes agree raw. All 6438 bytes outside 302 non-overlapping
four-byte ELF RELA fields agree. No raw-equal window. All fields have
addend -4 and zero unplaced bytes. PC32 covers the literals and table.
PLT32 covers 135 calls and 37 tail jumps. GOTPCREL at +2173 is the
indirect tail to Error::io via 0x64e13c8. The RELATIVE entry selects
0x5c54780 and its 120-byte body agrees outside its own five fields.
CFI programs agree after excluding FDE header pointers and trailing
zero padding. No LSDA. The replay rejects truncation, an opcode flip
and all 302 individual redirects against recorded destinations.

Resolve ThinLTO local symbols within their own object before considering
external definitions. Each of 77 direct helper symbols selects one
target. 23 match outside their own fields at 80 of 172 sites.
The remaining 92 sites, nested references, original types, CIE identity,
placement and integrated behavior remain open. No gate change.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, Capstone, GNU patch and
rustc/cargo 1.95.0. Use the locked RE-010-alt-action-serializers
dependencies offline with RUSTFLAGS="-C save-temps" and 16 dependency
codegen units. build.sh uses eight units for the harness, ThinLTO and
both LLVM inline thresholds set to 320. No program is linked or run.
From the repository root, initial capture used --record followed by
--register and make catalogue. Replay with

```sh
set -e
p=research/work-items/RE-001-node115-vote-global-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/vote-json.log
diff -u "$p/offline.log" work/vote-json.log
objdump -d -Mintel --start-address=0x28f20d0 --stop-address=0x28f3eae artifacts/node/115/hl-node
```
