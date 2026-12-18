#!/usr/bin/env python3
import os, shutil, sys
from pathlib import Path
where=Path(os.environ["CAPTURE_OBJECTS"])
where.mkdir(parents=True, exist_ok=True)
for filename in sys.argv[1:]:
    src=Path(filename)
    if src.name.startswith(("read_acks.read_acks.","read_acks.typed.")) and src.name.endswith(".rcgu.o"):
        shutil.copyfile(src,where / src.name)

