# RE-002 p01 · clap 2.34.0 App::get_matches_safe (library code)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate
function (`dependency: vendored-crates`, `vendored-crates:clap`), not first-party credit. Issue #11389.

## Result

One function on the vendored-crates-p01 list equals one compiled clap 2.34.0 body outside relocation fields
(`verify.py`, [records.json](records.json)):

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x165de90..0x165dfaa | 282 | `clap::App::get_matches_safe` (`self.get_matches_from_safe(&mut env::args_os())`, callee inlined) |

Registered as one new window, 282 bytes, in
[vendored-crates-p01-clap-get-matches-safe.json](../../byte-windows/vendored-crates-p01-clap-get-matches-safe.json).
The extent was not registered before (`overlaps.py` prints nothing, see [offline.log](offline.log)).
Of the 12 relocation fields, 7 resolve equal in the target (`std::env::args_os`, `drop_in_place::<clap::App>` 0x165e570 three times,
`<vec::IntoIter<OsString> as Drop>::drop` 0x1675a40, `panic_in_cleanup` twice), 4 stay open (imports: `memcpy`, `_rjem_sdallocx` twice,
`_Unwind_Resume`) and 1 differs: the call to `App::get_matches_from_safe_borrow::<&mut ArgsOs, OsString>` at 0x165dfb0, because our
compiled body of that callee (1,354 B here) is not the #115 body (1,379 B).

## Observations in #115

- 0x165de90 copies a 0x250-byte `App` by value, calls `std::env::args_os`, then 0x165dfb0 with (out, &app, &args), drops the `App` and the
  rest of the `ArgsOs` buffer (24-byte `OsString` elements). There is no error-exit path, so this is `get_matches_safe`, not `get_matches`.
- No direct caller was found (owners.tsv: class unknown).
- 0x165dfb0 (unregistered) still differs: #115 reads the std `RandomState` keys through an inline `%fs:` thread-local access where our
  build calls the TLS getter, and it tests `Vec` capacities with `test; jle` where ours compares with the niche values.

## Feature set

The `App` size settles clap's features. With the default features (`suggestions`, `color`, `vec_map`) `App` is 0x258 bytes and
nothing matches (negative control in offline.log). Without `vec_map` it is 0x250. Of the feature sets without `vec_map`, only the empty one
(`default-features = false`) also gives a `drop_in_place::<App>` that resolves equal to #115's 0x165e570; with `suggestions` four
references differ, and with `color` the body does not match (sweep outside this packet). The packet pins `default-features = false`.

## Harness

`src/main.rs` builds a small `App` and calls `get_matches_safe`. clap 2.34.0 (`default-features = false`), tikv-jemallocator 0.6.0,
rustc 1.95.0, release, ThinLTO, overflow checks, `CARGO_INCREMENTAL=0`. The lock is the `rt_cli_regex_par_crypto` lock of
[RE-002-node115-rust-tls-runtime-census](../RE-002-node115-rust-tls-runtime-census/README.md), pruned by cargo to this crate's dependencies
(no version changed). `build.sh` is a plain locked registry build with `-Csave-temps`; `extract.py`, `link.py`, `target.py` and `verify.py` come from
[RE-002-i3929-p01-http-builder-header-string](../RE-002-i3929-p01-http-builder-header-string/README.md).

## Reproduce

```
sh research/work-items/RE-002-i3929-p01-clap-get-matches-safe/build.sh "$TMPDIR/b"
mkdir "$TMPDIR/out"
PYTHONPATH=research/work-items/RE-002-i3929-p01-clap-get-matches-safe python3 -B research/work-items/RE-002-i3929-p01-clap-get-matches-safe/extract.py "$TMPDIR/b/target/release/deps/p01_clap_get_matches-*.rcgu.o" "$TMPDIR/out" 0x165de90
python3 -B research/work-items/RE-002-i3929-p01-clap-get-matches-safe/verify.py
```
