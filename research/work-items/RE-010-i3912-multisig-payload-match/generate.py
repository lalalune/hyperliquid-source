"""Monomorphize payload checks for the independently recovered #115 action enum."""
from pathlib import Path
import re
import csv

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCHEMA = ROOT / "src/action-dispatch/src/dispatch.rs"
FALLBACK = ROOT / "src/action-wire/src/payload_recovery.rs"
SAMPLES = HERE.parent / "RE-010-node115-dispatch-switches"


def source():
    layout = (SAMPLES / "roots.rs").read_text()
    layout = layout[layout.index("type P ="):layout.index("#[repr(C)]\nstruct State")]
    examples = (SAMPLES / "cases.rs").read_text()
    examples = examples[examples.index("fn nested("):examples.index("const USER:")]
    definitions = re.findall(r"^\s+(\d+) (\w+)\((.+?)\) =>", SCHEMA.read_text(), re.M)[:92]
    if [int(index) for index, _, _ in definitions] != list(range(92)):
        raise ValueError("action schema")
    with (HERE.parent / "RE-005-node115-action-signing/routes.tsv").open() as f:
        routes = list(csv.DictReader(f, delimiter="\t"))
    arms, calls = [], []
    for index, variant, ty in definitions:
        ty = ty.replace("Nested<P, V>", "Multi")
        args = f"x:&{ty},chain:u8,a:&Account,b:&Account,suf:&Suffix,sig:&Sig"
        if routes[int(index)]["payload"] == "User":
            calls.append(f"#[inline(never)] pub fn route_{index}({args})->Check{{"
                         f"checked({index},x as *const _ as usize,chain,a,b,suf,sig)}}")
        else:
            calls.append(f"#[allow(unused_variables)] fn route_{index}({args})->Check{{Ok(None)}}")
        arms.append(f"Action::{variant}(x)=>finish(route_{index}(x,chain,a,b,suf,sig)?,"
                    "(a,b,&act,&chain,suf,sig)),")
    votes = "V::V0([0;29])," + ",".join("V::V"+str(i) for i in range(1, 134))
    return "\n".join([(HERE / "dispatch.rs").read_text(), layout.replace("enum V {", "pub enum V {"),
                      *calls, "#[no_mangle] pub fn dispatch(act:&Act,chain:u8,a:&Account,b:&Account,"
                      "suf:&Suffix,sig:&Sig)->Reply{match act{", *arms, "}}", examples,
                      "fn votes()->[V;134]{[" + votes + "]}", (HERE / "cases.rs").read_text()])
