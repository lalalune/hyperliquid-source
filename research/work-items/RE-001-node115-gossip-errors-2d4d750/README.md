# RE-001 #3906 · Two clocked gossip failure writers

Foundation, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4. The foundation inventory brackets both wrappers.
The common Writer calls and record layout tie them to the same family
as the [success records](../RE-001-node115-residual-gossip-writers/).
Count two FDEs and one distinct unplaced body. No helper registration.

## Target observations

ELF VAs, exclusive ends. Each call is a direct E8 on an instruction
boundary from the enclosing FDE start. The first listener begins at
0x2accee0 and the second at 0x2ad0db0.

| FDE and extent | Literal and label | First load / call | Second load / call | JSON row |
| --- | --- | --- | --- | --- |
| 0x119d274 [0x2d4d750,0x2d4d9d0) | 0x605752 could not send evm kvs | 0x2acf20b / 0x2acf24f | 0x2ad31e7 / 0x2ad321c | 0x25f0600 |
| 0x119d2c8 [0x2d4d9d0,0x2d4dc50) | 0x60571d could not send abci_state | 0x2acee90 / 0x2aceeda | 0x2ad2e66 / 0x2ad2eb0 | 0x25ecc10 |

At 0x2acf20b the first producer stores a 22-byte label, a double
at record +16 and a dword at +24. At 0x2acee90 the other uses a
25-byte label and also stores a byte at +28. Both rows call 0x26a71c0
and 0x2774670, consistent with the IP and f64 fields of the success
records. Only the ABCI row loads true and false at 0x459fd8 and
0x5f144d. Both call the timed append at 0x14c37f0. The wrapper copies
56 bytes from RDX and later frees the allocation described by the
last 24 bytes on both normal and cleanup paths.

## Interpretation and controls

[extra.rs](extra.rs) appends an owned String to the success models.
This explains the cleanup and stride. The error type, original field
names and time units remain inferred. The borrowed row control emits
587 bytes for each wrapper, missing both extents. In the owning builds
the two unplaced bodies are identical. Of 42 equal-size FDEs, both
targets match either object outside the 13 fields. The PLT32 call at
field +389 separates them. Requiring all resolved destinations rejects
the crossed pair, both one-byte shifts and a low-bit flip at each byte.

| Start | Raw bytes equal | Equal outside fields | LSDA |
| --- | --- | --- | --- |
| 0x2d4d750 | 589/640 | 588/588 | 0x27bbb4 |
| 0x2d4d9d0 | 590/640 | 588/588 | 0x27bbd8 |

[compare.py](compare.py) checks six PLT32 and seven GOTPCREL
fields with addend -4 per wrapper. It verifies the CIE, CFI and
36 LSDA bytes separately. Replaying the 13 destinations into a
temporary buffer gives all 640 target bytes. The FLUSH slot at
0x64e0f88 resolves to 0x64ffe50. No direct vtable reference occurs.
The clock, roll, open and allocator slots are recorded in the census.
The dynamic allocator and final link remain outside this comparison.

Direct helper misses in this profile include Liner drop (108/213),
EVM row (1527/1247), ABCI row (1697/1449), lazy file (336/354),
buffer flush (347/346) and error drop (206 or 173/209). The lengths
are compiled/target. These are call bindings, with no recursive
identity claim. Next isolate the owned text formatter and the two
row writers. Full foundation identity remains open. No gate change.

## Reproduce

Run on x86-64 Linux with Python assertions. The clocked
writer build uses its original links allocator, locked dependencies
and offline Cargo builds. The initially missing tokio-macros crate
was restored with the locked fetch below. A separate build with the
validator packet's allocator gave identical unplaced bytes, helper
comparisons and field destinations. A ThinLTO suffix on flush_buf
differed across allocator builds. The verifier uses the full local
symbol for lookup and omits only the .llvm. suffix from reported
names. No executable is run.

```sh
p=research/work-items/RE-001-node115-gossip-errors-2d4d750
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu \
    --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml
for i in 1 2; do
    bash "$p/build.sh" work/gossip-err-$i
    bash "$p/check.sh" work/gossip-err-$i >work/gossip-err-$i.log
    cmp "$p/offline.log" work/gossip-err-$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

[offline.log](offline.log) saves versions, hashes, caller bytes,
target bytes and controls. [census.json](census.json) preserves
relocations, unwind and helper results. To regenerate use
`python3 "$p/compare.py" work/gossip-err-1 --write`, repeat the
checks, then run
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`
and `make catalogue`.
