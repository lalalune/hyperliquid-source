# RE-012 #3921 · How does perpsAtOpenInterestCap write its coin set?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Linked VAs, exclusive ends, static only. Base 4afce5e6d6.
No captured artifact or probe executed.

## Observations

[Request](../RE-001-i11361-w20-info-request-evidence/table.md) 31
uses response slot 32. The table at 0x642598 referenced by 0x2f00c30
selects 0x2f01340. The call at 0x2f0134a reaches 0x2ef4640, whose
call at 0x2ef4691 reaches 0x2eb07a0..0x2eb0c38. A second path
tail-jumps from 0x2ec6eaa. Count zero reaches the closing bracket
at +0x345 via +0x40. Nonempty input uses child links at +0x118,
parent index and node count at +0x110 and +0x112. At +0x130 the
index is tripled then scaled by eight. The string data and length
reach escaping at 0x2ecabd0. The writer emits a JSON array of
quoted coin names, with commas between entries.

## Reconstruction

[ser.rs](ser.rs) models a BTreeSet of derived string newtypes.
The auxiliary display use affects inlining. It receives no credit.
Plain String retains the 24-byte key size but yields 1192 bytes.
With the newtype, the full Serde collect_seq FDE matches 1134/1176
raw bytes and all 1176 after placing 12 four-byte ELF fields as
S + A - P. This is the only match outside those fields among ten
single-start FDEs with this length. A corrupted initial opcode and
each destination shifted by one fail separately. Writer CFI and
LSDA sites agree. Escape, reserve and grow place without extra
credit. Reserve has four additional trailing zero CFI bytes.
The comparison checks escape tables, runtime slots and tree panic
locations including the source path.

The original key declaration, reader behavior, other caller bodies,
external runtime code and linked unwind pointers remain open. This
is a shared dependency window. No gate change.

## Reproduce

Use fresh directories and cached dependencies from repo root.
[build.sh](build.sh) uses the locked offline dependency graph, rustc
1.95.0 opt-level 3, overflow checks, 16 rlib codegen units and four
for ThinLTO. Two allocator cfg warnings were observed. [offline.log](offline.log)
records versions and both replays. [census.json](census.json)
retains raw, placed, target and control bytes.

```sh
set -eu
p=research/work-items/RE-012-info-cap-set-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33Q work/i33R; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c cap.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33Q/cap.sha256 work/i33R/cap.sha256
```
