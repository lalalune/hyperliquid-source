"""Generate monomorphic arms using the two #115 crate implementations."""
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SCHEMA = ROOT / "src/action-dispatch/src/dispatch.rs"
VARIANTS = ROOT / "src/action-wire/src/variants.rs"
SAMPLES = ROOT / "research/work-items/RE-010-node115-dispatch-switches"


def source(mode):
    # Reuse the independently reconstructed VoteGlobal carrier and safe
    # constructors. Extract no code from the captured executable.
    layout = (SAMPLES / "roots.rs").read_text()
    layout = layout[layout.index("type P ="):layout.index("#[repr(C)]\nstruct State")]
    examples = (SAMPLES / "cases.rs").read_text()
    examples = examples[examples.index("fn nested("):examples.index("const USER:")]
    definitions = re.findall(r"^\s+(\d+) (\w+)\((.+?)\) =>", SCHEMA.read_text(), re.M)[:92]
    if [int(index) for index, _, _ in definitions] != list(range(92)):
        raise ValueError("action schema")
    arms, calls = [], []
    for index, variant, ty in definitions:
        if index in ("0", "5", "72"):
            call = f"unit(ctx,ACTION_VARIANTS[{index}].unit_struct().unwrap())"
            binding = "_"
        else:
            binding = "x"
            signature = "x:&" + ty.replace("Nested<P, V>", "Multi")
            value = "Input::Address(x as *const _ as usize)"
            params = "x"
            if mode == "spot" and index == "28":
                signature, value, params = "x:u32", "Input::Spot(x)", "*x"
            if mode == "stream" and index == "22":
                signature, value, params = "x:u64,y:u64", "Input::Stream(x,y)", "x[1],x[2]"
            # Separate receivers let the replay check the actual arm even
            # when the linked child has been shared with another variant.
            calls.append(f"#[inline(never)] fn child_{index}({signature},ctx:Tagged)->Event"
                         f"{{ctx.event({index},{value})}}")
            call = f"child_{index}({params},ctx)"
        arms.append(f"Action::{variant}({binding})=>{{ctx=ACTION_VARIANTS[{index}].tagged(handle);"
                    f"{call}}},")
    votes = "V::V0([0;29])," + ",".join("V::V"+str(i) for i in range(1, 134))
    return "\n".join([(HERE / "writer.rs").read_text(), layout, *calls,
                      "#[no_mangle] fn dispatch(x:&Act,handle:usize)->Event{let ctx;match x{",
                      *arms, "}}", examples, "fn votes()->[V;134]{[" + votes + "]}",
                      (HERE / "cases.rs").read_text()])
