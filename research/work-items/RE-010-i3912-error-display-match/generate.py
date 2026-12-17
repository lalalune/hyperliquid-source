"""Specialize the existing action-wire message table to a typed Rust enum."""
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
CRATE = HERE.parents[2] / "src/action-wire"
DISPLAY = CRATE / "src/error_display"
VECTORS = HERE.with_name("RE-005-node115-action-error-arguments") / "rendered.tsv"

# Each pair identifies a Rust field and how to construct it from the
# recorded writer cases. The constructors are only used by the replay.
FIELDS = {
    0x4228d20: ("Address", "Address(array(r,@))"),
    0x4228da0: ("Vault", "Vault(Address(array(r,@)))"),
    0x3c4cda0: ("Position", "position(r,@)"),
    0x38db4d0: ("Perp", "Perp(word(r,@))"),
    0x44dbec0: ("Event", "Event(r[@])"),
    0x41c6920: ("Order", "Order(std::array::from_fn(|i|word(r,@+8*i)))"),
    0x44dbf70: ("String", "asset(r,@+8).to_string()"),
    0x4228d60: ("Market", "Market(asset(r,@+8).to_string())"),
    0x4228de0: ("Leverage", "Leverage(u32::from_le_bytes(array(r,@)))"),
    0x46dd620: ("usize", "word(r,@) as usize"),
    0x46dd7b0: ("Scale", "Scale(f64::from_bits(word(r,@)))"),
    0x44dbe80: ("f64", "f64::from_bits(word(r,@))"),
    0x46dd780: ("Pause", "Pause(r[@])"),
    0x3d81950: ("Vec<u8>", "asset(r,@+8).as_bytes().to_vec()"),
    0x46dd820: ("u8", "r[@]"),
    0x3d526f0: ("Timestamp", "Timestamp(std::array::from_fn(|i|u32::from_le_bytes(array(r,@+4*i))))"),
    0x46dd5e0: ("u32", "u32::from_le_bytes(array(r,@))"),
    0x41c6930: ("Cancel", "Cancel(r[@])"),
    0x44dbf30: ("u64", "word(r,@)"),
    0x46dd7f0: ("&'static str", "asset(r,@)"),
    0x41c68e0: ("Borrow", "Borrow(r[@])"),
    0x44dbf20: ("Eth", "Eth(std::array::from_fn(|i|u128::from_le_bytes(array(r,@+16*i))))"),
    0x41c6910: ("Outcome", "Outcome(r[@])"),
}


def source():
    data = (DISPLAY / "messages.rs").read_text()
    texts = [s.strip().removesuffix(",") for s in data.split(" = [\n")[1].split("];")[0].splitlines()]
    slots = {int(k): re.findall(r"formatter_va: (0x\w+), source: (\w+)\((\w+)\)", v)
             for k, v in re.findall(r"(\d+) => &\[(.*)\]", data)}
    if (len(texts), len(slots), sum(map(len, slots.values()))) != (418, 81, 97):
        raise ValueError("message table shape")
    defs, arms, constants, cases = [], [], [], []
    for tag, text in enumerate(texts):
        args, fields = [], []
        for j, (formatter, kind, value) in enumerate(slots.get(tag, [])):
            number, va = int(value, 0), int(formatter, 0)
            if kind in ("PayloadRef", "PayloadWord"):
                name = "ab"[j]
                ty, init = FIELDS[va]
                fields.append((number, ty, name, init.replace("@", str(number))))
                if ty == "Vec<u8>":
                    text = text.replace("{}", "{:?}")
                args.append(name)
            elif kind == "StaticWord":
                limit = f"LIMIT_{tag}"
                ty, literal = (("u64", number) if va == 0x1689420 else
                               ("f64", struct.unpack("<d", struct.pack("<Q", number))[0]))
                constants.append(f"const {limit}:{ty}={literal};")
                args.append(limit)
            elif kind == "Immediate":
                float_expr = f"f64::from_bits({value})"
                args.append(float_expr if va == 0x1688740 else f"Amount({float_expr})")
            else:
                raise ValueError(kind)
        # 235 and 391 format the second field first. In 200 and 392 rustc
        # places the narrower asset after the tag before the order payload.
        if tag in (235, 391):
            fields.reverse()

        def variant(column):
            suffix = "(" + ",".join(x[column] for x in fields) + ")" if fields else ""
            return f"E{tag}{suffix}"

        defs.append(variant(1) + ",")
        cases.append(f"{tag}=>Failure::{variant(3)},")
        write = "write!(f," + ",".join([text] + args) + ")"
        if len(fields) == 2:
            write = "{let (a,b)=(a,b);" + write + "}"
        elif fields and fields[0][1] == "&'static str":
            write = "{let a=*a;" + write + "}"
        arms.append(f"Self::{variant(2)}=>{write},")
    return "\n".join([(HERE / "types.rs").read_text(), *constants, "pub enum Failure {",
                      *defs, "}", "impl Display for Failure {",
                      "fn fmt(&self,f:&mut fmt::Formatter)->fmt::Result {match self {",
                      *arms, "}}}", "pub fn fixture(r:&[u8])->Failure {",
                      "match u16::from_le_bytes(array(r,0)) {", *cases,
                      '_=>panic!("invalid tag"), }}', ""])
