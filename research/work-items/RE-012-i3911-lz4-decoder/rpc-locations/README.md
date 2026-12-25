# RE-012 #3911 RPC decoder failure records

Transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay and reference base ec998a56c66a20c854e08c23a57c7ec27a6644ae.

## Reproduce

From repository root follow [rpc-placement](../rpc-placement/README.md)
for archive and Python staging. No captured program or compiled library runs.

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-locations
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" >work/lzproof/rpcl.log
cmp "$q/offline.log" work/lzproof/rpcl.log
```

## Evidence

Change types: non-ui

Proof of change: The RPC call and FDE replay in offline.log establishes
the decoder at ELF VA [0x477f8c0,0x4780322). Its 19 location references
select 16 distinct Rust records. The previous decoder link checked suffix,
line and column. Here two fresh Rust 1.95.0 ThinLTO builds of the licensed
lz4_flex 0.11.6 probe reproduce complete records. Use the counter-thin
compiler settings and vendor remapping from counter-metadata. Only probe
codegen units supply records. The comparison identifies them by source
coordinate across units, not by assuming the probe has the RPC layout.

Runtime logs: [offline.log](offline.log) gives section bytes before and after
remapping, ELF VAs, RELA bytes and path hashes. The object pointer field
is zero with R_X86_64_64 at offset zero. The complete compiled path has
one occurrence in target .rodata. Predict the dynamic entry from selected
record VA, R_X86_64_RELATIVE and that string VA. Compare all 24 bytes of
each record and each entry. No masks.

## Results and limitations

Test results: Exclude sink 174,42 at 0x6496f28 already verified in
[compressor-locations](../../RE-012-i3911-b-lz4-dictionary/compressor-locations/README.md).
Of the other 15 records, 13 differ without remapping and both core
records agree. Remapping brings 347/360 to 360/360 raw bytes plus 360/360
dynamic relocation bytes. All 720 individual byte mutations fail.
The controller can review these pairs for overlap against other packets.
No extra text or path credit, whole-image layout inference or gate change.
Next compare the short-input conversion's error vtable and drop slot.
