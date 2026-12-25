"""Inspect the old unfiltered probe and its four historical source controls."""
from hashlib import sha256
from pathlib import Path
import sys

from compiler import capture, only, require, refs


def window(path):
    for data in capture.objects(path):
        if b"4base2fu12file_n_lines" not in data:
            continue
        obj = refs.uc.Object(data)
        for names, section, at, n in obj.functions():
            if any(name.endswith("4base2fu12file_n_lines") for name in names):
                yield obj.body(section, at, n)


print("case\tbytes\tfields\tunplaced_sha256")
for folder in sys.argv[1:]:
    body,fields=only(window(Path(folder)),"full trial function")
    require(all(body[i:i+n]==bytes(n) for i,n in fields), "pre-filled compiler field")
    print(Path(folder).name,len(body),len(fields),sha256(body).hexdigest(),sep="\t")

