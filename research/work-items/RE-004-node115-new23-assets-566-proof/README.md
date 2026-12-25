# RE-004 #3908 · TokenGenesis address encoding in node #115

Assets, worker new23-assets-566. Tested base
`7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`, Linux x86-64.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are ELF virtual addresses. No captured code ran.

## Question and change

Does the array-derived H160 in the registered serializer emit the right
MessagePack element for both user balances and blacklist entries?

The existing b/src/main.rs drives l/src/lib.rs and tokgen.rs. Its exercise
leaves the blacklist empty. The model derives Serialize through User,
Address and H160([u8; 20]). Both L1Map variants forward their ordered rows
through collect_seq. The outer struct can match even when an element has
the wrong wire type. The locked workspace uses serde 1.0.229, rmp-serde
1.3.0, rmp 0.8.14 and serde_json 1.0.154. The recon binary uses
tikv-jemallocator 0.6.0. No dependency changes.

The earlier RE-004-i3916-assets-token-genesis-ser-mod manifest pins all
existing Rust units and manifests. To preserve it, l/src/wire.rs provides
an opt-in borrowed WireGenesis view, included by l/examples/genesis_wire.rs.
It uses the actual model, L1Map iterator, token serializer and BTreeSet.
The example exercises both representations, reversing input order, with
leading zeroes, mixed nibbles, all ff, and Wei 127 and 128. The original
derive and recon entry point remain unchanged. Callers must select the view.
The packet adds this replay, its output and checksums only.

## Observations

The seed list is empty. The catalogue assigns 0x2759150 to assets and
the three collect_seq bodies to foundation. RE-001-i3925-vaults-btreeset-collect-seq
already compares the set generic. The existing 0x22962a0 twin record
leaves its relocation destinations unverified.

* The rebuilt 1,083-byte parent has 44 raw unequal bytes in eleven
  four-byte ELF fields and zero differences elsewhere. The verifier uses
  only actual PC32 and PLT32 operands, checks the 23-byte key and seven
  reserve destinations, and follows the three calls. See offline.log for
  raw compiler hex, relocation offsets, types, addends and helper roles.
* The 815-byte sequences at 0x2268590 and 0x22384b0 each have two calls
  to a 312-byte tuple writer. The first goes through 0x228a720 to
  0x22962a0, the second through 0x22877f0 to 0x2296160. Both second
  elements reach 0x2296fa0 and the unsigned writer at 0x25e9f10.
  Its sub-256 branch tests the sign bit of dl and selects cc at 128.
* At 0x22962cd the direct path jumps to the buffer initialization.
  The call at 0x2296398 and both set paths at 0x2228d22 and 0x2228d65
  pass capacity 42, input length 20 and zero in r8d. The set loads rbx
  at 0x2228cca. Both references select GOT 0x64e4d08, whose actual
  R_X86_64_RELATIVE addend is 0x2eabb50. This registered impl-serde
  helper writes 0x30 0x78, tests the leading-nibble flag and looks up
  lowercase digits at 0x455d40. All three paths reach 0x25e8bf0.
  Its 32..255 arm writes d9 and a length byte.
* The new owned-Vec WireUser object uses the same 16 digit bytes and
  has a write_str relocation. Its own formatter is inline. The verifier
  logs the full object function with unresolved fields and checks the
  referenced table. Rust symbol hashes and anonymous names are omitted.
  All selected extents are checked against pcrel FDE starts and sizes in
  .eh_frame using work/index/node-115-fde.tsv, with full instruction
  decoding and local direct branch boundary checks.

## Inference and limits

The fixed width, flag and table imply a 42-byte lowercase string including
the prefix and leading zeroes. The old compact bytes start each first
key with dc 00 14. The view emits d9 2a 30 78. Four complete fixtures
match independently constructed bytes (188 compact, 242 named), including
the unaffected token row. The verifier rejects a corrupted capacity in a
copy of the decoded argument input and a corrupted str8 length in actual
Rust output. These are static and fixture checks, with no runtime oracle.
The new view has no compiler identity claim. No new registerable windows,
ownership changes, or gate credit. Helper error paths, allocator behavior,
unwind equivalence and callers above the parent remain open. A follow-up
can migrate the pinned derive when its original evidence can be versioned.

## Replay from root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0.
The verifier runs cargo +1.95.0 build -q -j2 --locked --offline --release
for --bin recon and --example genesis_wire, with save-temps, v0 symbols,
warnings suppressed and the workspace ThinLTO profile. Only the new example
executes. Use a clean work/566 directory for a fresh build.

```sh
p=research/work-items/RE-004-node115-new23-assets-566-proof
python3 "$p/verify.py" >work/566-replay.log && cmp "$p/offline.log" work/566-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
s=src/node115-assets-token-genesis-ser-mod
rustfmt +1.95.0 --edition 2021 --check "$s/l/examples/genesis_wire.rs"
a=research/work-items/RE-004-i3916-assets-token-genesis-ser-mod
python3 "$a/verify.py"
python3 "$a/twin.py"
```

make doctor passed. make verify passed imports then stopped on a pre-existing
packet digest mismatch for ../../../src/exchange/src/perp_trade_limits.rs
at the tested base. During checkout refresh the earlier ad6844e07f run
stopped on src/evm-rpc/src/handlers.rs. Full suite and integration remain
with the reviewer.
