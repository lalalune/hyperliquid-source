# RE-010 #3914 · Quoted nonce field

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
l1-shared base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Run
`bash research/work-items/RE-004-node115-nonce-key-decode/quoted-field/replay.sh`
from the repository root. Versions, options, byte rows and checks are in replay.sh and offline.log.
The parent records and RE-014-node115-json-string-scanner verify the input, FDEs,
relocation and scanner separately. Only source-built Rust runs.

## Evidence

Previously decode_key required already decoded bytes. The optional quoted feature
in src/node115-nonce-key-decode now consumes the actual field, leaving default
no_std users unchanged. In ELF VA [0x1e3e180,0x1e3e2a3), 0x1e3e1a8 loads
the whitespace mask, 0x1e3e1c8 commits each skip and exhaustion selects 5.
0x1e3e1f4 requires a quote before advancing +0x28 and clearing scratch length
+0x10. Slot 0x64e08f8 resolves to 0x5c56b60, the strict escape scanner with
byte output. Both borrowed and scratch results reach 0x26fa2a0 at 0x1e3e25c.
Tag 2 exits earlier. This justifies reusing scan with no final UTF-8 check.
The tuple caller and width rule are pinned in ../records.json.

## Results and limits

All 256 single-byte probes agree on cursor and projected category with the
verified operands and scanner EOF code 4. Probe 0 denotes departure to the
type helper, before any effects there. Removing TAB or moving the quote changes
one or two cases respectively. Seven feature tests pass in both profiles.
The first scratch fixture failed with 39 payload bytes. Adding the missing
odd digit exercises discard at width 40. Valid cursors and successful allocation
are assumed. No error allocation, native ABI, machine-code comparison, masks,
registration or gate claim. Next join the second field and closing delimiter.
