"""Write one source-order variant of src/node115-risk-spot-try-hold/src/main.rs.

usage: variants.py FORM OUT   (FORM in: direct base_first fields_then_meta eq_false match_bool)
fields_then_meta is the committed form.
"""
import json
import sys
from pathlib import Path

SPEC = json.loads(r"""{
 "old": "    let (token, Some(wei)) = ext::spot_token_wei(&sc.meta, spot, !order.is_buy, order.sz, order.px) else {",
 "forms": {
  "direct": "    let (token, Some(wei)) = ext::spot_token_wei(&sc.meta, spot, !order.is_buy, order.sz, order.px) else {",
  "base_first": "    let base = !order.is_buy;\n    let (token, Some(wei)) = ext::spot_token_wei(&sc.meta, spot, base, order.sz, order.px) else {",
  "fields_then_meta": "    let (is_buy, sz, px) = (order.is_buy, order.sz, order.px);\n    let meta = &sc.meta;\n    let (token, Some(wei)) = ext::spot_token_wei(meta, spot, !is_buy, sz, px) else {",
  "eq_false": "    let (token, Some(wei)) = ext::spot_token_wei(&sc.meta, spot, order.is_buy == false, order.sz, order.px) else {",
  "match_bool": "    let base = match order.is_buy { true => false, false => true };\n    let (token, Some(wei)) = ext::spot_token_wei(&sc.meta, spot, base, order.sz, order.px) else {"
 }
}""")
crate = Path(__file__).resolve().parents[3] / "src" / "node115-risk-spot-try-hold"
main = (crate / "src" / "main.rs").read_text(encoding="utf-8")
committed = SPEC["forms"]["fields_then_meta"]
assert committed in main
Path(sys.argv[2]).write_text(main.replace(committed, SPEC["forms"][sys.argv[1]]), encoding="utf-8")
