# RE-001 #3914 · ABI word reader 0x3918580

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 60130b9358. Does the new L1 decoder link also reproduce the
WordToken reader called by action 1? This is an Alloy dependency
window, allocated to foundation / vendored-crates.

## Evidence

The action 1 decoder [0x38d3eb0,0x38d47a1) calls 0x3918580 at
0x38d40a9 and checks the tag against 12 at 0x38d40ae. All addresses
are ELF virtual addresses. The reader FDE is [0x3918580,0x391860c).
It reads the cursor at decoder+16 and rejects a cursor greater than
usize::MAX minus 32. At 0x39185b5 it compares cursor+32 to the
buffer length at decoder+8. Equality succeeds. Either failure writes
tag 1 without advancing the cursor. Success advances by 32 at
0x39185ca, copies 32 bytes beginning at the original cursor into
output+1, and writes tag 12. This is consistent with an Overrun
error and a WordToken success value. The two calls at 0x39185b0 and
0x39185c5 pass an error value with tag 1 to 0x38f9750.

## Implementation and comparison

The [action 9 probe](../RE-001-abi-string-38d3490/) retains action 1
in its decoder library. It compiles licensed alloy-sol-types 1.6.1
from the [locked harness](../RE-010-node115-l1-shared-abi-decode/harness/).
In that link 0x3429c calls the Token::decode_from implementation at
0x3a090. The original [frame probe](../RE-001-abi-frames-38d3880/)
instead yields 144 bytes at 0x4e2c0. In particular it holds the tag
in BPL across the two checks. That control remains unmatched.

The two new links agree on .text, the complete STT_FUNC and FDE,
46 instruction boundaries plus the end, and the CIE/CFA programs
after pointer and trailing zero padding normalization. Neither reader
has an LSDA. Of 140 bytes, 134 are raw equal and all 132 outside two
four-byte PLT32 fields at decimal offsets 49 and 70 agree. Both fields
resolve to the same 213-byte Error drop at 0x38290. The checker
reuses the action 9 comparison of that drop and verifies both hashes.
It rejects individual mutations of all 140 source bytes, both target
call redirects, either omitted field and four shortened/extended bounds.
census.json preserves both frames, operands, caller records, the control
and raw differences. bodies.bin holds the compiled reader without edits.

## Reproduce

From repository root on Linux x86-64, with the harness dependencies
cached, rustc 1.95.0 (59807616e), Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and GNU binutils. Both probes use overflow checking,
opt-level 3, ThinLTO and two codegen units. No compared binary runs.

```sh
D=research/work-items/RE-001-abi-token-3918580
P=research/work-items/RE-001-abi-frames-38d3880
S=research/work-items/RE-001-abi-string-38d3490
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-token.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$S/build.sh" "$W/base" "$W/linked"
python3 -B "$S/census.py" "$W/linked" > "$W/string"
cmp "$W/string" "$S/offline.log"
python3 -B "$D/census.py" "$W/linked" "$W/base" > "$W/replay"
cmp "$W/replay" "$D/offline.log"
readelf -Wwf artifacts/node/115/hl-node | grep 'pc=0000000003918580'
objdump -d -Mintel --start-address=0x3918580 --stop-address=0x391860c artifacts/node/115/hl-node
```

Regenerate with --write on census.py, register.py and make catalogue
with the packet staged. No duplicate credit for the caller or drop.
The current action 1 caller differs in extent from the node. The
earlier separate match remains its evidence. No vtable or external
data load occurs in this reader. Transitive cleanup, joint caller
identity and the complete component remain open. Next compare
the two links' inlining decisions inside the action 1 caller.
