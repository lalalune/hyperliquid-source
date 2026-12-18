# RE-002 #3929 · Hyper response and TLS stream Result cleanup

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Eight 201-byte compiler sections match 1,429 of 1,608 bytes directly. All
1,416 positions outside the six object relocations per section match. The
unmodified local links agree at 1,431 positions. None of these eight functions
is byte-identical. All 48 fields stay unresolved. No target address supplies
an operand to a compiler, to LLD or to a packed body.

The [component audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json)
retired nine aliases of `0x174d300`. Each differs at the direct call field
at +126. The comparison excludes the canonical owner and the separately
represented wrapper at `0x16cbdb0`. It uses eight different pairs of object
digest and section name. Each instance has a typed post-ThinLTO symbol, an
LLD map entry and the Rust section's six RELA records. Four GOT references
reach the same sdallocx, one PLT32 reaches the typed cleanup, and one PLT32
reaches the unwind import. The [replay](compare.py) rejects every single-byte
change outside the fields and omission of any one field.

| Starts | Reached method | Evidence |
| --- | --- | --- |
| `0x15893d0`, `0x15a9350`, `0x15eeb70`, `0x2a9cb20`, `0x2c89b50`, `0x2e86f50` | 128-byte HTTP response cleanup | Each reaches a 694-byte Hyper Body, a 318-byte HeaderMap, a 365-byte RawTable and 75-byte Extensions cleanup. |
| `0x16db450`, `0x2aa0cf0` | 115-byte MaybeHttpsStream cleanup | Both use SSL_free, BIO_meth_free and close through dynamic imports, plus PollEvented, Registration and panic cleanup edges. |

The six wrappers returning responses use `hyper::Error` in their error arm.
The stream candidates use `MaybeHttpsStream<TcpStream>` in the success arm.
Operand-free wrapper bytes alone cannot distinguish these layouts. The
typed helpers, allocator and deeper comparisons are supporting evidence,
with no new helper credit. The compiler's PollEvented callees are 156 and
582 bytes, while both corresponding node FDEs are 149 bytes. The wide
profile also produced a same-length stream wrapper with a 229-byte child.
[Baseline](baseline.json) and [offline output](offline.log) retain these limits.

## Futures version experiment

The TLS probe on futures-core and futures-channel 0.3.34 differs at all six
offsets +244..249 of five Hyper Body helpers. The node uses
`f0 48 83 61 28 fd` (locked AND to clear bit 1). That build uses
`31 d2 48 87 51 28` (exchange with zero). Holding the TLS probe and compile
options fixed and resolving only these two crates to 0.3.31 recovers the
locked AND in all five. The other response is an unchanged HTTP probe
control using 0.3.31. The two Cargo packages change together, so these
observations alone cannot identify the full original lockfile.

The cached public futures-core `src/task/__internal/atomic_waker.rs` files
support the distinction. The release in `AtomicWaker::take` uses fetch_and
in 0.3.31 (file SHA-256
`0418206de25768f691944c81f61ccec2c362751e56757bf812385c8ef01081fe`)
and swap in 0.3.34
(`67d3e3177332e95696bc727420beadc1af44b5c96da78ac8f97f9f5bae4fb143`).
The verifier pins the resulting Cargo.lock and compares each full helper
independently with its own object relocations. The six differing bytes
are instructions outside the recorded fields.

## Replay

Use the [HTTP probe](../RE-002-node115-tokio-http-pairs/README.md) compiler,
Ubuntu CC environment and offline caches. First build that probe in
`work/http-pairs-{a,b}` and the [TLS probe](../RE-002-node115-tokio-h2-error-raw/README.md)
in `work/http-tls-{a,b}`. Use unused paths for the 0.3.31 TLS build.

```sh
packet=research/work-items/RE-002-node115-tokio-result-streams
(cd "$packet" && sha256sum -c MANIFEST.sha256)
for k in a b; do
    python3 -B "$packet/compare.py" --http-dir "work/http-pairs-$k" \
        --baseline-dir "work/http-tls-$k" --target-dir "work/http-tls31-$k" --build
done
```

Omit `--build` for retained paths. Add `--strict-local` to require identical
[local object metadata](local.json). Both clean roots passed this stricter
comparison. No compiled probe or captured binary ran.
