# RE-005 #3911 — ABCI greeting map rows at the receive boundary

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference source `49135676e20b169d3ee6d8fd0402ae053d58e55b`.
The question is how Kind0 / Maps reads both counts and charges each signature.
The implementation and regression are in `src/net-utils/{src,tests}/stream_protocols.rs`.

## Observations

[Selected disassembly](target.log) uses linked ELF VAs. The parent packet's
dispatch table assigns 0 to the blob, height and hash arm. At 0x5821dd9
the hash decoder receives the cursor. Tag 1 at 0x582b560 reaches 0x5ad0aa0.
After the first 32 bytes, the left and right paths (0x5ad0b10 and
0x5ad0b91 → 0x4de6059) each supply 0x542bfd0 as the row callback.
The final hash costs another 32 bytes at 0x582b72e.

* Collectors 0x5825bb0 and 0x5826110 call 0x5821250 for the count,
  multiply by 96, cap initial capacity at 0x2aaa rows and refund 96 before
  each callback. The [vector packet](../../RE-005-i3929-serialization-vec-decode/README.md)
  covers the collector bodies. This connects them to both map fields.
* With marker 255 and more than eight bytes remaining, 0x5821320 passes
  (2,12) without advancing. At eight bytes the slow helper through slot
  0x64e6c38 advances one and passes (3,12). Slot 0x64e7f78 writes tag 3
  and both arguments. These correspond to expected U32 or U64 and found
  Reserved in the fork. The old usize path reported expected Usize.
* The row consumes 20 address bytes, then calls 0x5821540 twice at
  0x542c025 and 0x542c0a3, then reads a raw byte. The list callback
  0x542efe0 has the same signature suffix. Each group reserves 32 and
  refunds eight before each scalar. This explains the charge even when
  input ends immediately after the address.

## Rust interpretation and checks

Use the fork's existing tuple vector decoder and BlockSignature field
decoder. On this target the Rust tuple occupies 96 bytes. The synthetic
frame uses 29 wire bytes per row (20 address, eight small varints, one
recovery). With 1,025 left rows and one right row the payload spans
29,826 bytes. Its peak charge is 64 + 1,025 × 96 = 98,464. One less
fails. At equality a five-byte plain header plus the payload leaves the
cursor at 29,831 for the next Kind5 frame. The header and equality
check follow [the frame plan](../../RE-012-tcp-frame-plan-115/README.md).

[Base with new tests](before.log) failed all three regressions (exit 101).
[Patched](after.log) passed 6/6 (exit 0). Logs retain version and hash
commands and raw test sections, omitting unrelated compiler warnings.
The 1,025-slot check observes the local vector before downstream map
construction. The old growth policy yielded 2,048. No allocator ABI is inferred.

## Reproduce from repository root

Use the same test file on both revisions, changing only the implementation
back to the base for the negative run in a disposable checkout. Cargo
and rustc were stable 1.97.1, default test profile. The two additional
suites passed 5/5 Rust and 5/5 Python. GNU binutils 2.42, Python 3.12.3.
The commands below compare selected instruction lines by VA from the
unwind index and omit objdump's nearest-symbol annotations.

```sh
p=research/work-items/RE-012-node115-stream-protocols/re005-3911-map-rows
elf=artifacts/node/115/hl-node
sha256sum "$elf"
make index fde-index
readelf -rW "$elf" | grep -E '064e6c38|064e7f78'
for start in 2b780d0 2b788e0 5821aa0 582b520 5ad0aa0 4de6040 5825bb0 5826110 5821430 5821150 5821250 58225c0 5822700 542bfd0 581fec0 58253f0 542efe0 5821540; do
    end=$(awk -v s=0x$start '$1==s {print $2}' work/index/node-115-fde.tsv)
    objdump -dwMintel --start-address=0x$start --stop-address=$end "$elf"
done | sed 's/ <.*//' | awk 'NR==FNR {if (FNR>4) keep[$1]=1; next} $1 in keep' "$p/target.log" - | diff - <(tail -n +5 "$p/target.log")
export CARGO_TARGET_DIR=work/3911/target
cargo +stable test --quiet --locked --offline --manifest-path src/net-utils/Cargo.toml --test stream_protocols -- --test-threads=1 --format pretty
cargo +stable test --locked --offline --manifest-path src/bincode-fork/Cargo.toml --test vector_prefix --test signature_groups
python3 -m unittest -v tests.test_stream_protocols_115
```

Only offline Rust fixtures and static selections were checked. No captured
execution, authentication, signature validation, compiled identity or gate
claim. The wire adapter still returns original rows for downstream
normalization. A separate question is whether the sibling 0x2ce1dc0
has identical count diagnostics and cursor effects.
