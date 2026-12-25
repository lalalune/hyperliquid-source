# Locus `ctr` element reader 0x3b6c150: `next_element_seed::<ExchangeCounters>` (#11389)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only.

## Result

| Window | Bytes | Relocation-field bytes | Differing outside them | Raw-equal | Registry |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x3b6c150..0x3b6c200` `SeqDeserializer<Copied<Iter<u8>>, rmp_serde Error>::next_element_seed::<PhantomData<ExchangeCounters>>` | 176 | 16 | 0 | 161 | new |

One new window, 176 bytes, equal to the compiled function outside its 4 relocation fields. The census over
every node FDE of 176 bytes returns only 0x3b6c150, and `records.json` binds each relocation to one node
destination (the element decoder 0x3c31040, `memcpy`, the overflow panic location and `panic_const_add_overflow`).

## Observations

- The compiled function comes unchanged from the committed state harness of
  [RE-008-fam-a-order-decoders](../RE-008-fam-a-order-decoders/README.md) (`build.sh state`, ThinLTO, 16 codegen
  units, rustc 1.95.0). This packet adds no Rust source; `check.py` runs that build and picks the function by its
  v0 symbol.
- 0x3b6c150 has one caller, the Locus byte-string sequence reader 0x2fc21d0, at 0x2fc2bfc. That call is element 10,
  `ctr`, in [RE-008-locus-msc-fields-115](../RE-008-locus-msc-fields-115/README.md) (value 0x100 bytes). The
  harness models `ctr` as `ExchangeCounters` (0x100 bytes).
- The element decoder it calls, 0x3c31040 (125 B, already registered as `node115-serde-core-vis2-3c31040`), is
  equal outside relocations to this build of `ExchangeCounters::deserialize::<U8Deserializer<rmp_serde Error>>`
  (125 B, 106 raw-equal; scratch check, not part of this packet records). It always returns the invalid-type
  error, so the reader returns `Err` for every byte; only the end-of-sequence path returns `Ok(None)`.

## Inference and limits

- Upstream serde code instantiated for an exchange state type: registered under `exchange` with
  `dependency: vendored-crates` (the convention of the other `ExchangeCounters` windows). Not first-party credit.
- The match fixes the element value size (0x100), its niche (the dword at +8 of the decoder result) and the error
  type; it does not prove the `ExchangeCounters` field list, which comes from the harness.

## Reproduce

```sh
P=research/work-items/RE-008-p15-exchange-counters-seed
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/check.py --out "$TMPDIR/ecs"
python3 -B -m unittest tests/test_p15_exchange_counters_seed_115.py
```

`check.py` rebuilds and checks `bodies.bin` and `records.json` (about 5 minutes); `--write` rewrites them, registers
the window in `research/byte-windows/deps-exchange-counters-seed-p15.json` and pins the evidence digests. Needs
`cargo +1.95.0` with the locked dependencies cached. No captured binary is executed.
