# RE-007 #3920 · Main recent OI guard encoder, Linux x86-64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Worker part-dex-registry-03.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64, rustc 1.95.0. Both make checks passed. Doctor reports analysis ready and exact rebuild incomplete. All 43 dex-registry tests passed. The additional release test compares 220 encodings across both modes and unsigned width boundaries.
- Proof of change: The base byte catalogue had the Main caller and both helper starts but lacked 0x2c7dea0. The seed catalogue had zero items. The independent projection in `src/dex-registry/identity/recent_oi_guard` produces the complete missing function. Coordinator candidate for dex-registry is [0x2c7dea0,0x2c7e0a9), 521 bytes, source `placed.hex` decoded as hex, SHA-256 `7a8b5ccb114ef7ed3834544980b9d06b6226f466d6d77776eabe268b04420c48`.
- Runtime logs: [offline.log](offline.log) records the static comparison and Rust test. No captured code ran.

From repository root, run

```sh
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/dex-registry/Cargo.toml --target-dir work/d03/registry
p=research/work-items/RE-007-node115-part-dex-registry-03-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations

The verifier reads .eh_frame records at the indexed FDE addresses and checks the caller and callee extents. At 0x2bc2806 the caller forms rsi from r14+0x48 and calls the callee at 0x2bc2864. The callee reads writer+0x1b to select 0x82/0x92. Its named path writes last_bucket then bucket_millis. The value loads at 0x2c7dee1 and 0x2c7dfa5 use guard+8 then guard+0. Both call 0x25e9f10. All 129 decoded instructions are reachable including five reserve paths.

The Vec-only probe initially yielded 515 bytes. Retaining the fallible writer specialization alongside the Vec serializers yielded a 521-byte Vec symbol. 497 bytes agree before placement, including all 493 outside the seven E8 rel32 operands. The verifier identifies each rebuilt destination from its ELF symbol and recomputes signed displacements to the two catalogue witnesses named in the log. It checks their raw identity records against the ELF. No target operand is copied. All 521 placed bytes compare without masks. A corrupt input call fails symbol resolution. Flipping the +8 load displacement or first call displacement after placement fails comparison.

## Interpretation and limits

The Rust model uses NonZeroU64 for bucket_millis to obtain the observed layout. This encoder alone cannot establish a nonzero invariant or the original Rust types. The production schema uses u64 and remains unchanged. Differential tests cover 11 last_bucket values and 10 positive periods in array and map modes. Zero periods remain outside this projection. The test links the actual registry with its date-time, disabled-record and disabled-state codec path dependencies. Permissions, scans, sub-deployer operations and registry mutation paths are outside this writer.

The harness uses vendored serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.15. The existing write_uint witness uses rmp 0.8.14. Placement uses established helper roles and addresses, without claiming matching local helper bodies, unique linkage, original dependency versions, whole-node identity or a gate change.
