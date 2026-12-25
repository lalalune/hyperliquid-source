RE-001 i3912: info server JsonRejection response helper (0x2f07400)
==================================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only;
the captured node was never executed. Found on the action-wire lead part list (allocated by address proximity, #3912); the
code belongs to component info-api.

Observation
-----------

- 0x2f07400..0x2f07545 (325 B, one FDE) has no direct caller. Its only reference is the GOT slot 0x64e8910, called at 0x2e3f34e
  inside the registered info request handler body 0x2e3ed10 (component info-api). A GOT call means the callee is in another crate.
- The body reads the variant of a 24-byte axum 0.6.20 JsonRejection (niche tag, jump table) to pick the status 422/400/415 or
  400/413, formats the rejection with JsonRejection's Display (GOT 0x64dfd10 -> 0x1465260, registered axum body), calls
  drop_in_place<JsonRejection> 0x2f08cc0, then Cow<str>::into_response (GOT 0x64dfd08 -> 0x146ae30) and stores the status at
  response+0x68. axum 0.6.20 is the version the binary's panic paths name (RE-002-node115-data-objects/versions.tsv).
- It formats a stack copy of the rejection but drops the original argument.

Source and match
----------------

harness/ (rustc 1.95.0, thin LTO, overflow checks, 16 codegen units, tikv-jemallocator 0.6.0, axum 0.6.20, tower 0.4.13) holds
the helper in a library crate:

    let (status, body) = { let r = r; (r.status(), r.to_string()) };
    (status, body).into_response()

The build is equal to 0x2f07400 outside 13 relocation fields (277 of 325 bytes raw-equal; jsonrej.py runs the operand check of
RE-008-alt-state-decoders/census.py). A second fresh build reproduces it (offline.log). The lib also has a small info-style
route whose handler extracts Json<String>, modelled on research/work-items/RE-002-axum-route-service/probe; without it the helper
is 326 bytes.

Negative results (offline.log)
------------------------------

- --features bare (no company route): 326 bytes.
- --features direct, (r.status(), r.to_string()).into_response() without the inner move: 309 bytes (no stack copy).
- drop_in_place<JsonRejection> (0x2f08cc0, 252 B) is 241 B in this build: not matched, not registered.

Inferences and limits
---------------------

- Inference: the node has a first-party helper that turns a JsonRejection into a plain-text response with the rejection's own
  status, in a crate other than the info handler's. Its name and crate are not known; the label says so. The inner move
  ({ let r = r; ... }) is one source shape that gives the same code, not a claim about the node's exact spelling.
- The company route is a build device for the codegen-unit contents, not a claim about the node's handler.
- Relocation fields stay masked. No gate changes.

Reproduce
---------

    cd research/work-items/RE-001-i3912-p05-info-json-rejection/harness
    RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=<dir> cargo +1.95.0 build --release --locked
    cd ../../../..
    python3 research/work-items/RE-001-i3912-p05-info-json-rejection/jsonrej.py --verify --rebuild <dir>/release/deps
