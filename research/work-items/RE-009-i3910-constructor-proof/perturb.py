"""Derive controls only from the generated tree. No ELF or map is read."""
from pathlib import Path
import shutil
import sys


def variant(base: Path, out: Path, writer: bool, erased: bool, cut: bool):
    assert not (cut and erased)
    shutil.copytree(base, out)
    for file in ("entry.rs", "reverse.rs", "archive_index.rs", "state_tables.rs"):
        p = out / file
        text = p.read_text()
        app = file in ("entry.rs", "reverse.rs")
        if erased:
            if file == "archive_index.rs":
                text = text[:text.index("pub struct Index {")] + text[text.index("pub static TXS:"):]
                text = text[:text.index("pub static GROUP:")]
            if app:
                text = text.replace("    black_box(&archive_index::GROUP);\n", "")
            assert "GROUP" not in text and "fn index(" not in text
        if cut:
            for role in ("TXS", "NUMBERS"):
                text = "".join(s for s in text.splitlines(keepends=True) if not (
                    "pub static "+role+":" in s or "black_box(&archive_index::"+role+");" in s))
        if writer:
            if app:
                text = text.replace("    black_box(drop_in_place::<Writer> as *const ());",
                                    "    black_box(&archive_index::WRITER);\n"
                                    "    black_box(&state_tables::WRITER);")
            else:
                text += "\npub static WRITER: unsafe fn(*mut Writer) = drop_in_place;\n"
        p.write_text(text)


if __name__ == "__main__":
    base, directory = map(Path, sys.argv[1:])
    for mode in ("erased", "writer", "writer-erased", "cut"):
        variant(base, directory/mode, "writer" in mode, "erased" in mode, "cut" in mode)
