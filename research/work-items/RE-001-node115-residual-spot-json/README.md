# RE-001 #3929 · SpotMeta pretty JSON element

ABCI. Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1d7bf13cce. Does the two-field SpotInfo record also account for the
pretty JSON writer with a separate token helper?

## Evidence

ELF VAs, text file offsets VA − 0x1000. At 0x2925fe1 the parent loads
`spot_infos` at 0x5fe992, the same key as the ABCI
[SpotMeta MessagePack writer](../RE-001-node115-residual-spot-infos/README.md).
Call 0x2925ff3 enters 0x25a3830. Its call at 0x25a39cf enters the single
unassigned S3 FDE 0x2925b40–0x2925e3c exclusive. Keys `tokens` at 0x5feda3
and `deploy_time` at 0x5fea65 use 0x26077c0. The first value passes the
base to 0x22f8440 and checks RAX for failure at 0x2925bef. The time at
+16 uses 0x2506190. Allocation follows SpotMeta. The source module and
names are inferred.

## Comparison and limits

[pretty.rs](pretty.rs) uses serde derive and serde_json 1.0.154. A pair of
u64 or simple token newtypes lost the first error test and yielded 748
bytes. Two Option<NonZeroU64> layout stand-ins retain the fallible boundary.
This models the two words for the outer call only. There is no claim that
the actual tokens are optional or that the inner encoding is correct.
Version is a sibling compilation root and receives no credit.

Two clean builds reproduce the [764-byte STT_FUNC](bodies.bin). One
qualified result, zero raw-equal bodies. [comparison.json](comparison.json)
records 684/764 raw bytes equal, 684/684 outside RELA. Ten PLT32 calls,
six PC32 data references and four GOTPCREL operands each span four bytes
with addend −4. All destinations, dynamic slots and literals are checked.
The three serde_json ser.rs locations agree at 664:42, 2022:9 and 2032:9.
Source paths differ (83 vs 59 bytes). The target path lacks the version.
The FDE from +12 agrees with no LSDA. Replay tolerates compiler symbol
suffixes and source CIE distance. Start shift, truncation and an individual
low-bit flip at every byte are rejected.

Key and growth helpers agree outside relocations. SideMap measures 968 vs
749 and time collection 433 vs 316. No helper credit. Next recover the
token helper's fallible path and isolate the 693-byte 0x3c434c0 variant.
Complete data, vtable, unwind, helper and build closure remain open.
No runtime or identity gate claim.

## Replay

Linux x86-64 repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust/Cargo 1.95.0 (59807616e, LLVM 22.1.2).
Offline stock RE-006 orderbook-twap-writers lock, opt-level 3,
checked overflow, ThinLTO and 16 codegen units.

```sh
p=research/work-items/RE-001-node115-residual-spot-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15i work/i15j; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15i --register
make catalogue
make verify catalogue-check
```
