# RE-007 #3916 · Deficit vector handoff and cleanup call placement

Component risk, vendored Rayon 1.10.0. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 55be2ca51f1f037773453c3bb526e9650571bdd5. Static comparison only.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The two sibling packets RE-007-node115-risk-deficit-{consume,collect}
supply committed post-ThinLTO Rust bodies and object relocation records.
The first block independently checks placement from those records.
The second additionally checks fresh objects from two separate build roots.

```sh
d=research/work-items/RE-007-node115-risk-deficit-consume/consumer-placement
python3 -B "$d/check.py" > work/risk-place.json
cmp work/risk-place.json "$d/result.json"
for i in 1 2; do
  for n in consume collect; do
    RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --offline --release --locked --bin recon --manifest-path src/node115-risk-deficit-$n/Cargo.toml --target-dir work/risk-$n$i
  done
done
for i in 1 2; do
  for n in consume collect; do
    ln -s "risk-$n$i" "work/pair$i-$n"
  done
done
python3 -B "$d/check.py" work/pair1- work/pair2- > work/risk-built.json
cmp work/risk-built.json "$d/result.json"
```

## Evidence

ELF VAs. Bridge calls at 0x3ec0369 and 0x3ec0df9 reach
[0x442db80,0x442dc10). Its calls at +0x40 and +0x52 reach margin_deficits
and [0x35c3200,0x35c3316) respectively. The first returns a vector into
rsp+0x30, passed in rdx alongside the accumulator at rsp+0x10 in rsi.
The closure pointer goes back to output+24 only on normal return.
These names follow the Rust symbols. Full FDE extents and registry hashes
bind both bodies, the producer and the RawVec reserve helper. The ELF
dynamic relocation at 0x64df4a0 points to 0x635de30. The PLT jump for
resume reaches the 0x64ee178 import slot. See result.json for raw bytes,
relocations, offsets measured at the displacement, and destinations.

## Implementation and comparison

Use the Rust symbol and relocation kind to select each destination, ignoring
the prior resolved operands. Write S+A-P for PLT32 or GOT slot+A-P for
GOTPCREL, A=-4. No masks. Original bytes equal 128/144 and 251/278.
Both complete placed bodies equal, 422/422. Rejected 11 independent +1
binding shifts and 422 single-byte flips. This increment compares committed
objects. Fresh paired builds and exception metadata are separate checks.

## Results and limitations

No new coverage or gate. Both existing dependency windows are reused.
Placement assumes the registered layout. The two crates have different
inlining contexts. No single executable match, external library identity,
or verification of the underlying user map. Next compare both LSDA tables
and prove which frame frees each vector when reserve unwinds.
