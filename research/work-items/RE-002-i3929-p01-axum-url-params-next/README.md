# RE-002-i3929-p01-axum-url-params-next

- Target: node #115 (`a6e2897c...5301`), `.text` 0x14643c0..0x1464660 (672 B)
- Claim status: observation (static comparison of a clean rebuild; no target execution)
- New window: 1, 672 B.

## What was found

0x14643c0 is the `next` of the `GenericShunt` that `collect::<Result<Vec<_>, _>>()` builds in axum's
`routing::url_params::insert_url_params`. It compares each matchit key with `__private__axum_nest_tail_param` (31 B)
and `__private__axum_fallback` (24 B), decodes the value with `PercentDecodedStr::new` and returns
`(Arc<str>, PercentDecodedStr)`. Its matchit call goes through GOT 0x64dfcd8 to 0x47559b0, which is registered as
matchit 0.7.3 `ParamsIter::next`. The only callers are the two calls in the `Vec::from_iter` at 0x1468b40, called
from 0x1464660 (insert_url_params, 1417 B, not matched here).

The axum in #115 is 0.6.20 as a path crate under `/home/ubuntu/hl/code_Mainnet/z_vendor/axum` (as other packets in
this repository already found, e.g. RE-002-node115-dep-vendored-crates-axum-core-proof). Every axum panic Location
in #115 (14 distinct ones) points at a non-blank column of the 0.6.20 source (scratch check in this run, not part of the
evidence; 0.8.4 fits 6 of them, 0.7.9 fits 3).

## Method

`build.sh DIR` fetches axum 0.6.20 and matchit 0.7.3 from crates.io into `DIR/code_Mainnet/z_vendor`, builds
`src/main.rs` (one Router with a `Path<String>` route, polled once through `tower::ServiceExt::oneshot`) with
rustc 1.95.0, release, overflow-checks, thin LTO, axum features `tokio, http1, json`, `codegen-units = 24` for axum
and `--remap-path-prefix=DIR/code_Mainnet=/home/ubuntu/hl/code_Mainnet`. `extract.py` and `verify.py` are the
scripts of RE-002-i3929-p01-h2-framed-write-new.

Result: `functions 1 of 1 bytes 672`, 18 references equal, 6 open (imports: `_rjem_malloc` x2, `memcpy` x2,
`_Unwind_Resume` x2), controls fail as expected.

Negative control in offline.log: without the `codegen-units = 24` lines (default units) the same instance is 669 B
(its sret pointer is not returned in rax, the function is internal) and 0 of 1 functions match.

## Limits

- The codegen-units value is a fitted build setting, found by a scratch sweep (not part of the evidence): with
  features `tokio, http1, json`, units 16, 20 and 28 gave other bodies and 24 gave this one. #115's own axum unit count
  is not known. With 24 units `from_iter` is 422 B (#115: 459) and `insert_url_params` 1207 B (#115: 1417);
  offline.log prints both sets of sizes. The neighbours are not reproduced.
- The axum feature set `tokio, http1, json` is an inference: #115 has no strings of the matched-path, query or form
  rejections. In the scratch sweep at default units, adding matched-path changed this body and form, query,
  original-uri, tower-log, headers, macros or http2 did not.
- Symbol names in objects.json carry hashes of the absolute build path; offline.log compares objects.bin bytes and
  the name-free structure of objects.json.
- Tagged `dependency: vendored-crates`, component `foundation`, like the other registered axum windows.
