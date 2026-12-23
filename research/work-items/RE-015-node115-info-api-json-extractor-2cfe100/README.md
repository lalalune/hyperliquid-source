# RE-015 / #3921: the /info JSON body extractor poll at `0x2cfe100` (partial)

- Component: `info-api` call target; the code is axum-extra `WithRejection` (dependency `axum-extra`), monomorphised for the
  /info request type. Not first-party credit.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Function: one complete FDE, `0x2cfe100..0x2cfe3e2` (738 B). This packet registers no window and changes no gate.

## Observed (offline.log)

- The only reference to `0x2cfe100` in the ELF is `.rela.dyn` slot `0x6450468`, slot +0x18 (poll) of vtable `0x6450450`
  (drop `0x2dee600`, size 0x130, align 8). No call/jmp rel32 targets it. The vtable only code user is the info request
  handler body `0x2e3ed10` (registered, info-api). `RE-002-node115-dep-vendored-crates-axum-extra-proof` already ties this
  FDE to axum-extra 0.8.0 `with_rejection.rs` 121:88 (async-trait 0.1.83) with a stand-in probe (322 B).
- Future state: `Request<Body>` (0x110 B, memcpy) at +0, `&S` at +0x110, the boxed inner future at +0x118/+0x120, state
  byte +0x128, drop flag of the request +0x129. The inner future is 0x240 B with vtable `0x6453150`, whose drop
  `0x2deded0` is registered as `<axum::json::Json<serde_json::Value> as FromRequest>::from_request::{{closure}}` (its registered drop-glue label) and whose poll is
  `0x2e45a40` (1,485 B, unregistered).
- Output: `Poll<Result<_, _>>` of 64 B. First word `0x8000000000000037` is Pending and `0x8000000000000036` the error
  (24 B copied); any other value is Ok (64 B copied).

## Build (`compare.py`, `harness/`)

rustc 1.95.0, release, thin LTO, overflow checks, jemalloc; locked axum 0.6.20, axum-core 0.3.4, axum-extra 0.8.0,
async-trait 0.1.83, hyper 0.14.29, http 0.2.12, bytes 1.11.1, serde_json 1.0.151 (versions from
`RE-002-node115-data-objects/versions.tsv`). The harness builds `WithRejection<Json<InfoRequest>, Rej>::from_request`;
`InfoRequest` is a layout stand-in (55 variants, 64 B, the first holds a `String`) and `Rej` wraps `JsonRejection`.
Six `dp*` functions only add users of the `Parts` and `Body` drops.

| Build | Size | Insns |
| --- | ---: | ---: |
| node `0x2cfe100` | 738 | 166 |
| `InfoRequest` 56 B, no `dp*` | 658 | 150 |
| `InfoRequest` 64 B, no `dp*` | 674 | 150 |
| `InfoRequest` 64 B, with `dp*` (committed harness) | 709 | 157 |

With the committed harness the normalised diff (addresses and displacements removed) has 22 node and 13 built lines:

- register choice: `r12`/`r13`/`rbp` are permuted in the poll-result and vtable code;
- one landing pad (the inner box vtable drop unwinds): the node inlines `<Box<dyn Future> as Drop>::drop` (dealloc
  with size and align from the vtable, 10 instructions); the build calls it out of line (`mov rsi,r12; call`).

Negative results (offline.log): codegen-units 1, 2, 3, 4, 5, 6, 8, 12, 16 and 32 for the harness crate, and four extra users
of the inner box drop glue, all leave the build at 709 B.

## Inferred

- The /info handler third extractor is `WithRejection<Json<InfoRequest>, R>` with an `R` laid out like `JsonRejection`
  (24 B, copied unchanged), and `B = hyper::Body` (Request 0x110 B; its drop is split into the `Parts` drop `0x2df6b30`
  and the `Body` drop `0x2df7370`).
- `InfoRequest` is 64 B with a capacity niche at offset 0 and 54 niche variants, which fits the 55-entry request tables.
- The remaining difference is an inlining decision in a cleanup path, not source: the node build has users or a
  codegen-unit placement of the `Box<dyn Future<Output = Result<Json<InfoRequest>, _>>>` drop that this harness lacks.

## Unknown

- What makes the node inline the cleanup-path `Box::drop` (next: the codegen-unit simulator,
  `RE-012-node115-tcp-write-polls/cgusim.py`).
- The concrete `R` and its `From<JsonRejection>`, and `S`.
