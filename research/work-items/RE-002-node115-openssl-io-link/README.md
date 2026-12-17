# RE-002 · Boxing an SSL error as a Rust I/O error in node 115

The [independent probe](probe.rs) instantiates `std::io::Error::new` with
OpenSSL's SSL Error and ErrorStack. Its 182-byte SSL constructor matches
the complete .text FDE at `[0x5d00970,0x5d00a26)` in Linux x86-64 node
115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The unmasked linked body SHA-256 is
`e3c684dab8bb541a79c340c9622bcbd372d801c2a5ab3af4516b6775a5518c75`.
This is one additional foundation rust-std entry compared with registry
commit `7f3e2974cc08230c6aeda35d3b9e5f7513f27092`. The surrounding
placements are replays of existing proofs with zero additional credit.

## Independent links

The single GOT-reachable candidate is selected by the compiler bytes
outside all 11 source relocation fields. The source allocates the 32-byte
boxed SSL error, then its 24-byte I/O error container. Both table references
select the 88-byte [SSL Error table](../RE-002-node115-openssl-error-link/README.md)
with a Debug slot at +24. The table's drop slot is independently
[linked](../RE-002-node115-openssl-drop-link/README.md). The allocator,
panic, deallocation and unwind bindings are cross-checked against the
authenticated sysroot, prior packet and GOT or PLT data.

The cold allocation-error handler must end exactly where the adjacent
raw_vec::handle_error section starts. This resolves two possible handler
shapes. Three FDEs match the Custom destructor's compiler template.
Only one directly follows a complete std::io::Error destructor with the
required source alignment. Its three fields are independently linked
and verified. No captured instruction operands supply destinations.

All 11 fields must pass full raw equality. Shifting each destination by
one independently must break it. The per-field negative hashes are
retained. No node or probe code was run. The [offline log](offline.log)
records the versions and source comparison outputs.

## Adjacent runs

The verifier reads the existing tracing-core, SSL error, and destructor
proofs by hash, relinks both prior 209-byte std::io::Error drops and
the integer formatter, and reassembles the placed sections with rust-lld.
Both complete intervals compare without masks.

| Interval | Bytes | Alignment bytes | SHA-256 |
|---|---:|---:|---|
| 0x5d006c0 to 0x5d00fa0 | 2,272 | 258 | `2d7dc29119f5ce1b20bf6854c4847e5530188e05a18ef67cba055101e1e48d85` |
| 0x5d00fb0 to 0x5d01470 | 1,216 | 73 | `ff91799ecfeb2e2f596d89121d81b28806f46285dd17f8407eabb7b9ab632b06` |

These two runs omit the three unresolved TypeId FDEs at 0x5d00fa0,
0x5d01470 and 0x5d01480. Each occupies 14 bytes with two bytes of
alignment. The next [verified interval](../RE-002-node115-openssl-drop-link/README.md)
starts at 0x5d01490. The original Cargo graph and deployed DSOs remain
unknown.

## Offline reproduction

Follow the [OpenSSL error build](../RE-002-node115-openssl-error-link/README.md)
through its locked offline compile step. Retain OPENSSL_DIR and
CARGO_TARGET_DIR and the authenticated historical registry. The same
[Rust](../RE-002-node115-openssl-drop-link/RUST-LICENSE-MIT) and
[OpenSSL](../RE-002-node115-openssl-error-link/OPENSSL-LICENSE) upstream
terms apply. From the same checkout, run the following.

```sh
p=research/work-items/RE-002-node115-openssl-io-link
export IO_DIR="$(mktemp -d)"
git show 7f3e2974cc08230c6aeda35d3b9e5f7513f27092:research/byte-windows.json > "$IO_DIR/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --io-dir "$IO_DIR" --registry "$IO_DIR/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
