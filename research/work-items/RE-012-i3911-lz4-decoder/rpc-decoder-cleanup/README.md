# RE-012 #3911 Which RPC decoder calls release storage on unwind?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference tree 60ec7a248f7f44130c846f712942d8bd621179e3.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and the two
Rust 1.95.0 [dispatch links](../rpc-error-dispatch/README.md) with
pyelftools 0.32. Reuse the [decoder](../README.md) compiled Rust body
and emitted metadata. Only static reads and symbolic branch tracing.

```sh
p=research/work-items/RE-012-i3911-lz4-decoder
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=work/lzproof/py python3 -B "$p/rpc-decoder-cleanup/check.py" >work/d3911
cmp work/d3911 "$p/rpc-decoder-cleanup/offline.log"
```

## Evidence

Change types: non-ui

Proof of change: The parent compared the table. This replay connects
all 11 rows to both instruction streams and traces the four cleanup
entries. ELF VA 0x5ab57d5 calls through 0x64e7790 into
[0x477f8c0,0x4780322). Nine of 20 calls select local pads. The short
prefix From call at 0x477ffcb has none. The sink call at 0x477fc8e
selects 0x47802ef and restores the pointer from rsp+16. Entry
0x47802fb restores size from rsp instead. Entries 0x47802f9 and
0x4780304 use r15 and r13 directly. Each tests the resulting r13d
and skips sdallocx for zero. Otherwise the third argument is zero.
All resume the saved exception via 0x63f0a50 assuming release returns.

Test results: [offline.log](offline.log) records 603 instructions per
body by exhaustive linear decode, call bytes and all eight branch traces.
FDE 0x12c8354 improves from 73 to 84/84 bytes placing CIE distance,
initial PC and LSDA reference. LSDA 0x34e8ac agrees directly (68/68).
No masks. Each single low-bit flip breaks metadata equality. Bypassing
release or changing the pointer spill slot changes the trace.
make doctor and make verify passed. Baseline make catalogue-check
reported stale research/catalogue/byte-coverage.json before staging.

## Limits

Review these two metadata ranges for registration. Retain existing
node115-fp-transport-lz4-477f8c0 once. Branch traces do not establish
reachability of every size or allocator semantics. No runtime or gate
claim. Next compare the decoder CIE and personality binding in fresh links.
