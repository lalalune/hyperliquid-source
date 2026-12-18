# RE-001 #3929 · ABCI metadata MessagePack writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 01977902f9. One unassigned S3 row, ABCI component. Static only.

## Evidence

The [visor state study](../RE-008-visor-abci-state-115/README.md) follows
the JSON branch from 0x50de010. The [file writer study](../RE-008-hyperliquid-data-files-115/README.md)
identifies the .rmp extension test. Decoding from the enclosing FDEs
confirms 0x5942b6f calls this wrapper and 0x50de152 calls 0x51ae110.
The other arm at 0x50de1d8 calls the registered ABCI serializer 0x51adf60.
These are ELF virtual addresses in the node. No supervisor code is included.

The .text FDE [0x51ae110, 0x51ae393) has no LSDA. Map and array
headers take six entries. At 0x51ae17f, 0x51ae1c4 and 0x51ae209,
the writer loads words at +16, +24 and +32 for hardfork_version,
initial_height and height. At 0x51ae26b the tag at zero selects
a word at +8 or the None path calling 0x52f0080. The latter writes
0xc0 at 0x52f00b4. The consensus_time argument starts at +40.
The final call at 0x51ae33f passes +52 to 0x520be60, whose
key at 0x91f9a8 is wall_clock_time. Both times reach 0x5307510.
This supports the optional u64 and two NaiveDateTime fields in
[replies.rs](replies.rs). Original names and aliases remain inferred.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0,
binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-001-node115-abci-meta-rmp
python3 "$p"/replay.py --check work/abci-meta-a
python3 "$p"/replay.py --check work/abci-meta-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x51ae110 --stop-address=0x51ae393 artifacts/node/115/hl-node
```

Initial capture used --record then --register on distinct output directories.
[build.sh](build.sh) uses the locked RE-007 batch 4 dependencies,
serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15 and chrono 0.4.46.
It stops at post-ThinLTO objects. This is a probe configuration.
[replay.py](replay.py) adapts the RE-001 SubDeployerAllow checks.

## Comparison and limits

Two builds gave the same [compiler bytes](objects.bin) and
[records](records.json). One relocation-qualified window, zero
raw-equal windows. 581/643 raw bytes agree and 567/567 agree
outside 19 ELF RELA disp32 fields. Every reference is checked at
its exact destination. All six keys are checked in both images.
Each single low-bit flip across the 643 positions and truncation
by one byte failed comparison. See [offline output](offline.log).

The three helper symbols resolve through the object's references.
Their 619 non-relocation bytes agree, as do the 28 exception-table
bytes for collect_str. The four functions have 47 matching decoded
CFI rows after subtracting start PCs. No helper credit is taken.
The time formatter GOT entries resolve to 0x1628bc0 and 0x162a760,
registered chrono 0.4.38 Debug bodies. This does not establish the
original lockfile. Secondary data, vtable contents, remaining callee
bodies, linked placement, encoded unwind identity and whole-component
identity remain open. No gate change. Next check the adjacent time
lock writer's two different boolean paths at 0x51ae535 and 0x51ae58a.
