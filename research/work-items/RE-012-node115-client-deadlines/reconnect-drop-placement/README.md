# RE-012 #3911 | Which reconnect cleanup placements are unique?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a5cd51eca69c8912b191833b7195f875a26bc04. Static observation.
The queued worker calls the client destructor at 0x5a7fc2d. The poll's
unwind arms enter measured and wrapper cleanup at 0x5ab2df6 and
0x5ab2e0a (state stores before calls). See [deadline evidence](../README.md)
and [socket evidence](../../RE-012-node115-tcp-client/README.md) for the
state layout, original offline Rust 1.95.0 builds, locks and compiler options.

## Reproduce

From the repository root with Python 3.12.3 and assertions enabled, run

```sh
p=research/work-items/RE-012-node115-client-deadlines/reconnect-drop-placement
python3 -B "$p/place.py" | tee "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only reads the ELF and archived compiler inputs and writes local results.
No new builds or captured execution. Each source section is hash checked
against its parent records.json. [Results](results.json) include source
hashes, ELF VAs, target hex, placed hashes and every trial as VA, layout
index and unequal byte count. Binary offsets index [placed code](placed.bin).

## Evidence and comparison

Decode all 135313 header entries and check each relative FDE start.
Compare each entire section at every same-size .text FDE. Use the
prior layout for external symbols, even when moving the caller.
Fields are offset and symbol or GOT slot VA plus addend (-4).
Apply PLT32 and GOTPCREL with signed little-endian S+A-P. Check all
four GOT slots through ELF RELATIVE records. Try both assignments of
the erased Arc symbols. Layout zero uses 0x64dfdc8 then 0x64dfdb8.
No masks or target instruction input to placement. Perturbing each of
29 destinations by one and flipping one bit per output byte independently
break equality. [Offline output](offline.log) records all five unique hits.

| ELF VA | Unlinked equal | Placed equal / length | Trials |
|---|---:|---:|---:|
| 0x5a5b2e0 |181|198/198|164|
| 0x5a485d0 |100|115/115|2066|
| 0x5a47e40 |62|73/73|149|
| 0x5a419f0 |111|136/136|250|
| 0x5a41f10 |153|174/174|125|

## Results and limitations

607 to 696 equal bytes, 2749 rejected placements. Controller can upgrade
existing rust-core windows node115-client-deadlines-{5a5b2e0,5a485d0,5a47e40,5a419f0}
and node115-tcp-client-5a41f10 in table order with zero masks. No added
extent. Uniqueness is conditional on the recorded layout. The duplicate
Arc names alone cannot identify their order. Helper internals, LSDA, outer
poll mismatches and whole ELF remain open. No gate requested. Next check
the inner Stream connector and its four dispatch tables.
