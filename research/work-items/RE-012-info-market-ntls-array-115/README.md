# RE-012 #3921 · Why was the maxMarketOrderNtls sequence 64 bytes too long?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison on 6cd3e447ba. Linked addresses with exclusive ends.
Neither the probe nor any captured code was executed.

## Evidence

The [earlier amount comparison](../RE-012-info-amount-chain-115/README.md)
retains the original 1195-byte negative result. The dispatch call
at 0x2f00e58 reaches 0x2ef6820. Its call at 0x2ef6871 selects the
complete writer FDE 0x2eb1920..0x2eb1d8b. The branch at +0x43
jumps to the shared close at +0x155 for zero rows. The +0x146
comparison selects the singleton exit or a loop with stride 16.
Both paths load a byte key before reloading the serializer buffer.
The 99 comparisons at +0x68 and +0x1e5 delimit the three-digit
case. Four references reach the 200-byte decimal digit table at
0x641fee. The calls at 0x2eb1a3d and 0x2eb1bd7 reach 0x2edf980
for the quoted amount. Both error branches bypass the closing
bracket and return at the epilogue.

## Compiled comparison

[ser.rs](ser.rs) adapts the MIT amount probe. A Serde-transparent
newtype gives the observed load order for both keys. This is one
source model. The binary does not establish the original declaration
or that the byte was a DEX identifier. All variants keep the key at
zero and amount at eight. A plain u8 again produces 1195 bytes.
An ordinary derived newtype produces 1131 bytes and all 19 relocation
sites agree. The two loads are reversed at +0x61 and +0x1de, leaving
14 byte differences outside relocation fields.

The transparent build matches 1068/1131 raw bytes and 1131/1131
after applying the 19 four-byte ELF fields as S + A - P. Among 32
equal-length single-start FDEs, only this one matches outside the
fields. Flipping the first opcode and shifting each destination
separately fail. Writer CFI agrees and there are no LSDA sites.
The amount serializer, formatter, escape, reserve and grow place
without additional credit. The formatter object has four additional
trailing zero CFI bytes. The comparison checks the digit table, amount
precision descriptor, escape tables and runtime slots. External code,
linked unwind pointers, other users and full component identity remain
open. No gate change.

## Reproduce

Use fresh directories from repo root with cached dependencies.
[build.sh](build.sh) uses locked offline Cargo, rustc 1.95.0 opt-level
3 with overflow checks, 16 rlib codegen units and four for ThinLTO.
The allocator emits two cfg warnings. [offline.log](offline.log)
records both replays. [census.json](census.json) retains the raw,
placed, target and control bytes.

```sh
set -eu
p=research/work-items/RE-012-info-market-ntls-array-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33S work/i33T; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c ntls.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33S/ntls.sha256 work/i33T/ntls.sha256
```
