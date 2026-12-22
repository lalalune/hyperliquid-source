# RE-002 · tokio CoreStage drops of two hyper-fork client tasks (0x15de9c0, 0x15dfe00)

- **Issue**: #11389 (part of #3929). **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Credit**: two dependency windows (288 bytes, `vendored-crates`, component `foundation`), relocation-qualified,
  not raw-equal (261 bytes equal before relocation). They replace the partial rows `node115-i3929-hse2-15de9c0` and
  `node115-i3929-hse2-15dfe00` (each one non-relocation byte off). No first-party credit, no gate change.

## Result

| Start | Bytes | Function |
|---|---:|---|
| `0x15de9c0` | 144 | `drop_in_place::<CoreStage<Map<PollFn<Client<C>::send_request closure>, _>>>` |
| `0x15dfe00` | 144 | `drop_in_place::<CoreStage<Map<MapErr<conn::Connection<MaybeHttpsStream<TcpStream>, Body>, _>, _>>>` |

[census.json](census.json) holds the relocation rows and the decoded destination of every field; [offline.log](offline.log)
holds the commands and their output.

## Observations

- The earlier candidates came from harnesses built with crates.io hyper 0.14.29 (wave5) and 0.14.32 (zforks wave3).
  Their single differing byte is a layout constant: `cmp byte [rdi+0x78], 2` where #115 has `[rdi+0x70]`
  (0x15de9c0), and `cmp dword [rdi+8], 8` where #115 has `, 2` (0x15dfe00).
- #115 links `z_forks/hyper-fork` (hyper 0.14.16 with the node patch) and `hyper-tls-fork`. The
  [RE-002-i3929-p01-hyper-fork-client](../RE-002-i3929-p01-hyper-fork-client/) harness, copied here unchanged, gives
  both target constants.
- At `codegen-units` 3 to 16 for the probe crate the futures-util CoreStage drops are 169 to 180 bytes: the
  `Box<dyn ...>` release in the cleanup pad is inlined. At 1 and 2 they are 138 or 144 bytes and call it out of line,
  as #115 does (call to `0x15e7650`). Both windows come from the cg 1 build; cg 2 also gives 0x15de9c0 (offline.log).
- 0x15dfe00 matches two harness instances with the same body (IO type `TcpStream` and
  `MaybeHttpsStream<TcpStream>`). The tail-called future drop `0x15db000` is registered as the
  `ProtoClient<MaybeHttpsStream<..>>` drop (`node115-zforks-thinlto-rust-core-15db000`), so the packet owner rule
  excludes the `TcpStream` instance and the label names `MaybeHttpsStream`.

## Unknowns

- 0x15de9c0: the connector type `C` is not determined. The harness instance is the `HttpConnector` client; the
  tail-called `Pooled<PoolClient<Body>>` drop (`0x15d9d30`) does not name the connector.
- Both tail-called future drops are `callee-differs` against the harness bodies (reported, not required by
  [match.py](match.py)): the windows prove the CoreStage drop bodies, not the inner future drops.

## Method

[match.py](match.py) is the p01 hyper-fork matcher with one change: `build_delta` takes the registry label from
`packet.json` `labels` when one is given, so the label states what the evidence determines instead of the harness
symbol. [packet.json](packet.json) limits the scan to the two extents. [sweep_ocmp.py](sweep_ocmp.py) and
[sweep_symdis.py](sweep_symdis.py) produced the codegen-units sweep lines in offline.log.

## Reproduce

Run `harness/setup.sh`, append `[profile.release.package.hl_hf_probe]` with `codegen-units = 1` to
`harness/Cargo.toml`, then:

```sh
p=research/work-items/RE-002-i11389-hyper-fork-corestage-drops
RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --locked \
  --manifest-path $p/harness/Cargo.toml --target-dir work/hfk/t1
python3 -B $p/match.py --generate work/hfk/t1/release/deps
python3 -B $p/match.py
```

`--generate` rewrites census.json and bodies.bin; the plain run verifies the committed packet. The matcher skips
extents that other ids occupy, so take the old rows out of `research/byte-windows.json` before regenerating from
scratch.
