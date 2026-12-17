# RE-011 #3922 · Positional eth_feeHistory newestBlock

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to [positional count](../positional-count-3922/README.md)
at e71079a6460d2b3d2a3156f042e30b91617dc041.

## Observations

[Static log](static.log) records unmasked bytes at half-open linked ELF VAs.
After count extraction, 0x2d0c227 calls 0x2d10a60. Its comma branch reaches
0x2d10b31, calling 0x1d6b1f0. The quoted path calls 0x26e9e00 at
0x1d6b279. The decoded slice goes through slot 0x64dfae0 to 0x143e0e0.
Before dispatch by length, 0x143e0ed calls slot 0x64df650 (0x141cc40)
and loads the returned pointer and length at stack +0x10 and +0x18.

For ASCII under 16 bytes and scalar tails, 0x141cd30 tests unsigned
(byte - 65) mod 256 below 26 and ORs that bit shifted left five into
the byte. At 0x141ccb0, lanes with no high bits use wrapping addition
of 0xbf, unsigned minimum with 25 and equality to select the same
0x20 mask. The returned slice therefore lowercases ASCII A through Z.
Table 0x459da4 selects safe, latest, pending, earliest and finalized
for lengths 4, 6, 7, 8 and 9. The prefix check at 0x143e1a5 compares
the transformed bytes against little-endian 0x7830.

Success tag 8 at 0x26e9e48 yields the selector pair. The reader returns
it under tag 3 at 0x2d10c61. The poll copies it through stack +0x100
to +0x1d0 at 0x2d0c765. Future 0x2a1fd20 reads mode and height at
+0 and +8. Mode 5 skips tip lookup and mode 4 reduces a positive count
by one at 0x2a1feba. With tip 12 and count two, pending starts at 12
and other tags at 11. Explicit 0XA selects 10 even with tip 12.

## Inference and checks

Only the positional handler lowercases the second string before calling
the existing selector parser. The [earlier selector analysis](../../RE-011-node115-storage-selector-parse-boundary/README.md)
describes lowercase comparisons inside that parser. Other callers,
non-ASCII processing from 0x141cd9a, named params and exact conversion
error data remain outside this result. Next trace the non-ASCII branch
before extending normalization. No captured execution or identity claim.

[Before](before.log) and [after](after.log) start at the Cargo runner
line on 970ef220acda6505bca816bdcd1d81b67ca85233 with new tests alone
(exit 101, two failures) and then the handler fix (three pass).
[Full crate](related.log) passed 68 tests on refreshed base
d5a97f007170832b2148f79dd70f474800a91817 plus patch. Both bases have
evm-rpc tree 70499ae325885c7958e040b50bf1009715a10596.
Run from the repository root. Static checks reuse the parent digest,
FDE and relocation checks and flip bits only in local instruction copies.

```sh
export CARGO_TARGET_DIR=$PWD/work/w6/target
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test fee_history_handler positional_newest -- --test-threads=1
rustfmt +stable --edition 2021 --check src/evm-rpc/tests/fee_history_handler.rs
uname -sm
cargo +stable -V
rustc +stable -V
python3 -V
sha256sum artifacts/node/115/hl-node src/evm-rpc/{Cargo.lock,src/handlers.rs,tests/fee_history_handler.rs}
cargo +stable test -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml
python3 -B - <<'PY'
import runpy, hashlib, capstone
v = runpy.run_path("research/work-items/RE-011-node115-fee-history-request-admission/verify.py")
data = v["data"]
print("RE-011 #3922 Linux x86-64 #115", hashlib.sha256(data).hexdigest(), "Capstone", capstone.__version__)
def read(a, n):
    return v["read_va"](data, a, n)
for span in """
2d0c215-2d0c244 2d10a9c-2d10aa1 2d10b26-2d10b44 2d10ba8-2d10bb5
2d10c61-2d10c74 2d10d11-2d10d2e 1d6b250-1d6b288 1d6b2ad-1d6b2c2
1d6b2fb-1d6b302 26e9e09-26e9e57 143e0e0-143e1ac 143e1ce-143e1e1
143e201-143e22c 143e230-143e282 143e295-143e2f7
141cc83-141cd06 141cd11-141cd9a 2d0c75d-2d0c76d 2d0c7b1-2d0c7e7
2a1fd67-2a1fd6f 2a1fe39-2a1fe71 2a1fea1-2a1ff06
""".split():
    a, b = (int(s,16) for s in span.split("-"))
    assert any(lo <= a < b <= hi for lo,hi in v["extents"])
    raw = read(a,b-a)
    assert sum(i.size for i in v["md"].disasm(raw,a)) == len(raw)
    print(span, raw.hex())
for a,b in [(0x2d0c227,0x2d10a60),(0x2d10b31,0x1d6b1f0),(0x1d6b279,0x26e9e00)]:
    assert v["relative"](a,"e8") == b
    print(hex(a), "calls", hex(b))
for a,b in [(0x26e9e42,0x143e0e0),(0x143e0ed,0x141cc40)]:
    slot = v["relative"](a,"ff15")
    assert v["relocs"][slot] == b
    print(hex(a),hex(slot),hex(b))
assert v["relocs"][0x64455a8] == 0x2a1fd20
table = v["relative"](0x143e107,"488d0d")
print(hex(table),read(table,24).hex(),[hex(v["arm"](table,i)) for i in range(6)])
for a,op,c in [(0x141cc93,"660f6f05",191),(0x141cc9b,"660f6f0d",25),(0x141cca3,"660f6f15",32)]:
    addr = v["relative"](a,op)
    assert read(addr,16) == bytes([c])*16
    print(hex(addr),read(addr,16).hex())
for a,expected in [(0x141cd3d,"cmp dil, 0x1a"),(0x141cd45,"shl dil, 5"),(0x143e1a5,"cmp word ptr [rdi], 0x7830")]:
    def decode(raw):
        i = next(v["md"].disasm(bytes(raw),a))
        return i.mnemonic+" "+i.op_str, i.size
    raw = bytearray(read(a,8))
    s,n = decode(raw)
    assert s == expected
    raw[n-1] ^= 1
    assert decode(raw)[0] != expected
    print(hex(a),s,"rejected",decode(raw)[0])
PY
```
