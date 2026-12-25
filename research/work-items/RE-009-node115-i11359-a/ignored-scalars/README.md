# RE-009 #11359 · ABCI restart map ignored scalars

Storage / serialization, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c421deef3509807f10d5d9ec1a1d872968fafe75. ELF VAs throughout.

## Evidence

The earlier map-truncation packet stopped at EOF. On a fresh value the
0x1b451e7 call enters 0x19ccaf0. Positive and negative fixed integers
supply discriminants 0 and e0. The table at 0x5064dc dispatches nil,
booleans and explicit numbers via 0x19ccb88. Reserved c1 writes 02 c1
directly. The indirect call at 0x19ccb99 resolves through RELATIVE
0x64dff68 to 0x14ba530. Only tag 9 continues the map at 0x1b4511d.
Other tags enter the map-presence cleanup path.

The numeric helper subtracts c0, accepts zero outside the table and
indexes 33 signed displacements at 0x4636c0. Its branches skip 0, 1,
2, 4 or 8 bytes. Short reads exhaust the slice and return tag 1.
The reader position is inferred from stores to +16 and +24. The Rust
probe checks the following byte via another deserialize operation.

## Reproduce

Run from repository root after make fde-index on Linux x86-64 with
rustc and Cargo 1.95.0, GNU binutils 2.42, Python 3.12.3, Capstone
5.0.7. The offline Cargo lock was resolved from the existing
RE-002-node115-rmp-serde-any-inner-census/harness lock to retain its
serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0. Only the new Rust
probe runs. No captured execution.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/ignored-scalars
for d in work/i11359rust4 work/ir6; do
  cargo build --locked --offline --release --manifest-path "$p/Cargo.toml" --target-dir "$d"
  python3 -B "$p/replay.py" "$d/release/restart-skip" >"$d.results"
  cmp "$p/offline.log" "$d.results"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

Both builds gave identical logs. offline.log records the complete numeric
FDE, compiled bytes, source and target hashes, dispatch entries and all
216/216 tag and continuation checks including every truncated width,
reserved marker and trailing 42. The altered success tag was rejected.
The harness tests a borrowed slice with no cached marker.

210/218 bytes raw equal, 218/218 after excluding only RIP disp32 at
+26 and +146 (decimal). The first points to a table with 33/33 equal
function-relative destinations. The second references identical 24-byte
file data, with the first word relocated in each image to the same
27-byte message. The probe caller tail jumps through its own RELATIVE
slot. Its 1640-byte FDE differs from the target's 1553 bytes and is
excluded from aligned comparison. The initial single-crate build also
differed at 1624 and 215 bytes. Splitting the reader into an rlib kept
the public helper ABI.

## Results and limitations

No new window or gate. Existing dependency records node115-rmp-anyinner-19ccaf0
and node115-rmp-json-w13-14ba530 already cover the code. The contribution
is the restart call and data linkage plus scalar behavior. No inference
of a full state decode, original build graph, whole ELF equality or
checkpoint acceptance. Next verify nested map and sequence failure
propagation and the depth counter.
