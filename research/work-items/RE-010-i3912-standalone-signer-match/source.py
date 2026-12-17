"""Generate concrete standalone arms with the existing #115 Rust action carrier."""
import csv
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / "RE-010-i3912-multisig-payload-match"
sys.path.insert(0, str(PRIOR))
from generate import SAMPLES, SCHEMA
from verify import build, require


def routes():
    with (HERE.parent / "RE-005-node115-action-signing/routes.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require([int(row["index"]) for row in rows] == list(range(92)), "route indices")
    return rows


def source(rows, reverse=False):
    layout = (SAMPLES / "roots.rs").read_text()
    layout = layout[layout.index("type P ="):layout.index("#[repr(C)]\nstruct State")]
    examples = (SAMPLES / "cases.rs").read_text()
    examples = examples[examples.index("fn nested("):examples.index("const USER:")]
    definitions = re.findall(r"^\s+(\d+) (\w+)\((.+?)\) =>", SCHEMA.read_text(), re.M)[:92]
    require([int(n) for n, _, _ in definitions] == list(range(92)), "action schema")
    arms, calls = [], []
    for (index, variant, ty), row in zip(definitions, rows):
        ty = ty.replace("Nested<P, V>", "Multi")
        if row["standalone"] in ("User", "SendMultiSig"):
            calls.append(f"#[inline(never)] pub fn route_{index}(x:&{ty},chain:u8,suf:&Suffix,sig:&Sig)"
                         f"->Check{{checked({index},x as *const _ as usize,chain,suf,sig)}}")
            arms.append(f"Action::{variant}(x)=>fallback::payload_signer(route_{index}(x,chain,suf,sig)?,"
                        "(),|()|agent(act,chain,suf,sig)),")
        elif row["standalone"] == "AgentSendAsset":
            check = "x[18].get()!=suf.nonce" if reverse else "suf.nonce!=x[18].get()"
            arms.append(f"Action::{variant}(x)=>if {check}{{Err(Failure::BadNonce(false))}}"
                        "else{agent(act,chain,suf,sig)},")
        else:
            require(row["standalone"] == "Agent", "unexpected arm")
            arms.append(f"Action::{variant}(_)=>agent(act,chain,suf,sig),")
    require(len(calls) == 21, "typed call count")
    votes = "V::V0([0;29])," + ",".join(f"V::V{i}" for i in range(1, 134))
    return "\n".join([(HERE / "dispatch.rs").read_text(), layout.replace("enum V {", "pub enum V {"),
                      *calls, "#[no_mangle] pub fn dispatch(act:&Act,chain:u8,suf:&Suffix,sig:&Sig)"
                      "->Reply{match act{", *arms, "}}", examples,
                      "fn votes()->[V;134]{[" + votes + "]}", (HERE / "cases.rs").read_text()])
