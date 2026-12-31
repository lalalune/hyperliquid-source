"""Extract only error literal data and formatter arguments from the #115 Display arms."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_error_display_115 as display


def tables(image, rows):
    messages, args, raw = [], [], ["tag\ttemplate_hex"]
    for tag, _, kind, address, fields in rows:
        message = display.display_text(image, rows, tag).decode()
        messages.append("    " + json.dumps(message, ensure_ascii=False, sort_keys=True) + ",")
        if kind == "S":
            if "{}" in message:
                raise ValueError("literal contains a hole")
            continue
        if message.count("{}") != len(fields):
            raise ValueError("wrong argument count")
        _, length = display.parse_template(image, address)
        raw.append(f"{tag}\t{image.read(address, length).hex()}")
        values = []
        for formatter, (source, value) in fields:
            if source == "sp":
                arg = f"PayloadRef({value})"
            elif source == "sc":
                arg = f"PayloadWord({value})"
            elif source == "si":
                arg = f"Immediate({value:#x})"
            elif source == "va":
                word, = struct.unpack("<Q", image.read(value, 8))
                arg = f"StaticWord({word:#x})"
            else:
                raise ValueError(source)
            values.append(f"Argument {{ formatter_va: {formatter:#x}, source: {arg} }}")
        args.append(f'        {tag} => &[{", ".join(values)}],')
    data = [
        "// #115 literal and argument data from RE-005-node115-action-signing/display.py.",
        "use super::{Argument, ArgumentSource::*, ERROR_TAG_COUNT};", "",
        "pub(super) const MESSAGES: [&str; ERROR_TAG_COUNT] = [", *messages, "];", "",
        "#[rustfmt::skip]", "pub(super) const fn arguments(tag: u16) -> &'static [Argument] {",
        "    match tag {", *args, "        _ => &[],", "    }", "}", "",
    ]
    return "\n".join(data), "\n".join(raw) + "\n"


if __name__ == "__main__":
    data = display.TARGET.read_bytes()
    image, rows, targets, start, end, cases, bad, controls = display.build(data)
    if bad or cases != 12540:
        raise ValueError((cases, bad))
    source, raw = tables(image, rows)
    for path, contents in ((ROOT / "src/action-wire/src/error_display/messages.rs", source),
                           (HERE / "templates.tsv", raw)):
        if sys.argv[1:] == ["--write"]:
            path.parent.mkdir(exist_ok=True)
            path.write_text(contents)
        if path.read_text() != contents:
            raise ValueError(path.name)
    print("RE-005-node115-action-signing", display.DIGEST)
    print("Display", hex(start), hex(end), len(rows), "arms,", cases, "cases,", len(controls), "controls")
