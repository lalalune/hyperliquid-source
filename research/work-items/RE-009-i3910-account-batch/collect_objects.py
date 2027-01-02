"""Keep complete ELF objects defining the two probes, ignoring bitcode."""
from pathlib import Path
import shutil
import sys

from elftools.elf.elffile import ELFFile

dest, source = map(Path, sys.argv[1:])
dest.mkdir()
for path in sorted(source.glob("db_table_delete-*.rcgu.o")):
    with path.open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            continue
        stream.seek(0)
        for section in ELFFile(stream).iter_sections():
            name = section.name
            if name.startswith(".text.") and ("Tables6delete" in name or
                    ("DBCommon" in name and "5write17h" in name)):
                shutil.copyfile(path, dest / path.name)
                break
