#!/usr/bin/env python3
"""Replay rejected source variants for the partial #115 error converter."""
import shutil
import tempfile
from pathlib import Path

from verify import PACKET, START, END, build, va_bytes, sections, BINARY


def main():
    target = BINARY.read_bytes()
    target_body = va_bytes(target, sections(target), START, END - START)
    variants = [
        (
            "manual-code-enum",
            "    RpcErr::owned(code, msg)",
            "    let code = if code == -32603 { ErrorCode::InternalError } else { ErrorCode::ServerError(code) };\n"
            "    RpcErr { code, msg, data: OptionalData::None(0) }",
            285,
        ),
        (
            "reference-barrier",
            "return mylib::convert_inner(black_box(inner));",
            "black_box(&inner);\n            return mylib::convert_inner(inner);",
            372,
        ),
    ]
    for name, old, new, expected_size in variants:
        with tempfile.TemporaryDirectory(prefix=f"i3922-{name}-") as temporary:
            root = Path(temporary)
            harness = root / "harness"
            shutil.copytree(PACKET / "harness", harness)
            source = harness / "mybin" / "src" / "main.rs"
            text = source.read_text()
            assert text.count(old) == 1, (name, old)
            source.write_text(text.replace(old, new))
            code, _ = build(harness, root / "target")
            assert len(code) == expected_size, (name, len(code), expected_size)
            assert len(code) != len(target_body) and code != target_body, name
            print(f"REJECT {name}: {len(code)} B vs target 284 B; extent/equality claim rejected")
    print("PASS: 2/2 rejected variants reproduced offline without modifying the packet")


if __name__ == "__main__":
    main()
