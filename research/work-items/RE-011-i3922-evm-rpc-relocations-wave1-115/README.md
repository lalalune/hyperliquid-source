# RE-011-i3922-evm-rpc-relocations-wave1-115

Zero-peeking relocation placement wave (Wave 1) for **173** registered first-party `evm-rpc` (`#3922`) windows backed by `RE-011-i3922-forwarder-response-drops/bodies.bin` in Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Scope & Zero-Peeking Provenance

- Covers **173** registered `evm-rpc` forwarder response-drop windows across all 13 drop templates (`Result<Response<Body>, Error>`, `Response<Body>`, `Body`, `Option<Box<Extra>>`, `oneshot::Receiver<HeaderMap>`, `mpsc::Receiver<...>`, `Extensions`, `HeaderMap`, `h2::share::RecvStream`, `Request<Body>`, `request::Parts`, and `0x174d2a0`).
- Places **824** template-invariant relocations strictly zero-peeking from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_RELATIVE` GOT slots targeting disjoint `foundation` windows (`__rust_dealloc`, `panic_in_cleanup`, `oneshot::Inner::drop`, `Extra::drop`, `h2` drop helpers), and disjoint `foundation` direct callees (`component == "foundation"`).
- Upgrades **24 windows (`4,327 B`)** to **100.00% raw-equal** (`0` remaining relocations): `0x174fe20` (`231 B`), `0x174e5d0` (`75 B`), `0x174d2a0` (`94 B`), and 21 copies of `oneshot::Receiver<HeaderMap>` drop (`187 B` each).

## Verification

- `python3 -B -O research/work-items/RE-011-i3922-evm-rpc-relocations-wave1-115/rebuild.py --check`
- `python3 -B -O -m unittest tests/test_evm_rpc_i3922_relocations_wave1_115.py`

## Rule (h) retirement of 125 inputs (RE-001, 2026-12-17)

125 of the 173 input windows were FDE component twins (`node115-fde-comptwin-*`) of evm-rpc canonical windows. AGENTS rule (h) audit (`research/work-items/RE-001-node115-foundation-fde-twins/rule_h_twins.py`) showed that each of them reaches at least one callee or literal other than the canonical, so the canonical bodies.bin source does not describe them. 63 of them are no longer registered. The other 62 stay registered only because 1f24c4dd8b (PR 11234) promoted them to RE-002 `*-link` placed bodies. Their records are held in `windows-component-promoted-hold.json` until the placed-operand policy decision (list of all 125: `rule-h-component-before.json` in that packet). This packet was never registered and places predicted operands (rule (g) policy review), so no registry credit changes. `rebuild.py --check` and the tests now re-add those 125 entries from the self-contained `previous.json` through `with_rule_h_retired()`, which fails on any other missing entry. The placement replay and its pinned outputs are unchanged.
