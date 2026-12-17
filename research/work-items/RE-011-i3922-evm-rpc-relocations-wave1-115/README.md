# RE-011-i3922-evm-rpc-relocations-wave1-115

Zero-peeking relocation placement wave (Wave 1) for **173** registered first-party `evm-rpc` (`#3922`) windows backed by `RE-011-i3922-forwarder-response-drops/bodies.bin` in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **173** registered `evm-rpc` forwarder response-drop windows across all 13 drop templates (`Result<Response<Body>, Error>`, `Response<Body>`, `Body`, `Option<Box<Extra>>`, `oneshot::Receiver<HeaderMap>`, `mpsc::Receiver<...>`, `Extensions`, `HeaderMap`, `h2::share::RecvStream`, `Request<Body>`, `request::Parts`, and `0x174d2a0`).
- Places **824** template-invariant relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_RELATIVE` GOT slots targeting disjoint `foundation` windows (`__rust_dealloc`, `panic_in_cleanup`, `oneshot::Inner::drop`, `Extra::drop`, `h2` drop helpers), and disjoint `foundation` direct callees (`component == "foundation"`).
- Upgrades **24 windows (`4,327 B`)** to **100.00% raw-equal** (`0` remaining relocations): `0x174fe20` (`231 B`), `0x174e5d0` (`75 B`), `0x174d2a0` (`94 B`), and 21 copies of `oneshot::Receiver<HeaderMap>` drop (`187 B` each).

## Verification

- `python3 -B -O research/work-items/RE-011-i3922-evm-rpc-relocations-wave1-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_evm_rpc_i3922_relocations_wave1_115.py`
