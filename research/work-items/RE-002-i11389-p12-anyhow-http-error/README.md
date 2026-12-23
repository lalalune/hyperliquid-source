# RE-002 #11389 · anyhow `Error::construct::<http::Error>` and `From<http::Error>` (p12)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Published-crate code (anyhow 1.0.86, MIT/Apache-2.0), registered with `dependency: vendored-crates`
under `foundation`, like the neighbouring anyhow vtable functions. It is not first-party credit.

## Result

| #115 | bytes | function |
|---|---:|---|
| `0x2a02530` | 162 | `anyhow::Error::construct::<http::Error>` |
| `0x2a02740` | 45 | `<anyhow::Error as From<http::Error>>::from` |

2 windows, 207 B, 175/175 non-relocation bytes equal, 8 relocations, every relocation destination
decoded in #115 ([offline.log](offline.log)).

`0x2a02740` (45 B) was already registered as `node115-fde-deptwin-2a02740`, an FDE twin of the
secp256k1 conversion `0x14cca30` with unverified relocation destinations. This packet does not
register it again and does not credit it. Its registered label ("conversion from secp256k1::Error")
and component (`action-wire`) are wrong: the error is `http::Error`, and its two callers `0x2ae9120`
and `0x2cb4938` are HTTP client code (they reference `content-type`, `application/json` and
"sending request"). `tests/test_foundation_fde_twins_115.py` pins twin rows to the component of their
canonical row. Follow-up (2026-12-23): the row was promoted in place to this packet's compiled body
(`bodies.bin` offset 162, records.json record 1), relabelled as the `http::Error` conversion and
re-tagged `foundation` / `vendored-crates`. The twin record stays in its `prior_candidate`, and the
test names this row in `PROMOTED_OWNER`. Same id and extent, so it is not credited again. New extent here:
`0x2a02530`, 162 B.

## Observations

- `construct` stores ErrorVTable `0x6444c78`. Its `object_ref` slot `0x2a01830` returns the dyn Error
  vtable `0x6444728`, whose Debug and Display entries are `http::Error` (`0x2e50480`, `0x2e505e0`,
  registered). The error is two bytes (`dil`, `sil`), as `http::Error { inner: ErrorKind }` is.
- The From wrapper captures a `Backtrace` (GOT `0x64e00b8`) and calls `construct`; the cleanup pad of
  `construct` calls `drop_in_place::<Option<Backtrace>>` `0x29f19b0` out of line.
- The harness is the seven-conversion company of
  [RE-002-i11389-anyhow-backtrace-drop](../RE-002-i11389-anyhow-backtrace-drop/README.md) plus one
  `http::Error` conversion, at two codegen units. At 256 units, or without the `io::Error`
  conversion, the cleanup pad inlines part of the Backtrace drop and `0x2a02530` no longer matches
  (both controls are in offline.log).
- http 0.2.12 is the version the #115 panic paths name (`z_vendor/http-0.2.12/`).

## Reproduce

From the repository root on Linux x86-64 with rustc/cargo 1.95.0, Python 3, capstone and the locked
crates in the local cargo registry (offline):

```sh
p=research/work-items/RE-002-i11389-p12-anyhow-http-error
python3 $p/verify.py            # committed bodies vs #115, every destination decoded
python3 $p/verify.py --build    # also rebuild the harness and require the same bodies
python3 $p/verify.py --controls # two changes and the windows they lose
(cd $p && sha256sum -c MANIFEST.sha256)
```

The probe is built, never run; the captured binary is only read.

## Unknowns

- The two callers of the From wrapper (`0x2ae9120`, `0x2cb4938`) are unregistered first-party code;
  which request builder fails with `http::Error` there is not established here.
