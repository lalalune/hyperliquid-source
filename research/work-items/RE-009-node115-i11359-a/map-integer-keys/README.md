# RE-009 #11359 · Integer field keys on local ABCI restart

Storage / abci, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and comparison base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
The parent covers sequence admission. RE-008-simulate-panic-source-115
identifies the named exchange field. This extends both to integer keys
in the outer map with a fresh marker and normal allocation.

## Evidence

All addresses are ELF VAs. offline.log includes actual FDE boundaries from
the decoded index, complete body hashes, selected instruction bytes and
signed dispatch entries. The local call at 0x26a38aa enters 0x1b44f30.
At 0x1b45161 positive fixints (including zero) supply class 0 and the
marker in CL. Negative fixints supply class e0. Explicit integers cc–d3
converge at 0x1b451a6 via the 0x578718 table. The RIP-relative call at
0x1b451b7 resolves through RELATIVE slot 0x64e4228 to 0x33e4c40.

* Class 0 tests CL. Unsigned cc–cf compare the entire 1/2/4/8-byte
  payload against zero without a swap. MOV preserves flags into SETNE
  at 0x33e4e25. Tag 9 and flag zero reach the same presence check at
  0x1b454ee as the exchange name. Its absent branch calls 0x199ce60.
  Nonzero instead selects 0x19ccaf0 with EDX=1 (inferred value skip).
* Signed d0–d3 and negative fixints route to four formatters sharing
  the invalid-type template at 0x44f07a and call 0x3046740. Its normal
  return stores tag 6 at 0x30467bd. Even signed zero takes this path.
  The caller branches on tag before consulting the flag.
* Short explicit payloads take tag 1 at 0x33e4dfe. Multi-byte readers
  consume the remaining bytes on shortage. The single-byte case is
  already exhausted. These paths precede any value decode.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7
and GNU readelf 2.42. Use make fde-index if the index is absent.

```sh
p=research/work-items/RE-009-node115-i11359-a/map-integer-keys
readelf -lW artifacts/node/115/hl-node
python3 -B "$p/replay.py" >work/keys115.log
cmp "$p/offline.log" work/keys115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The eight explicit integer dispatch pairs and both fixint classes now
have target-backed routes. The 446 checks exercise a manual projection
with all fixints, each single-bit payload change from zero, all ones,
suffixes and every incomplete payload length. They check consistency
against the branch interpretation, without executing the capture.
No compiled Rust comparison, masks, registration or gate requested.
No claim about arbitrary value skipping, full map success, allocator
failure, unwind, real checkpoint loading, certificates or later roots.
Next trace duplicate detection across numeric and named keys.
