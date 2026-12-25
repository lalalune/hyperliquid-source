"""Detach unlinked symbol records. No access to any captured program or measured reference."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import refs


class Symbols:
    # Only object symbol lookup is needed. Do not construct a node or placement engine.
    symbol = refs.placer.Placer.symbol

    def __init__(self, files, library):
        self.build = refs.placer.Build([p.read_bytes() for p in files], library)


def digest(b):
    return sha256(b).hexdigest()


def capture(group, files, library):
    symbols = Symbols(files, library)
    output = []
    for path, obj in zip(files, symbols.build.objects, strict=True):
        for names, sec, offset, n in obj.functions():
            if group == "account":
                wanted = ((n in (239, 729) and "FixedBytes" in names[0])
                          or (n in (374, 458) and "serialize_entry" in names[0]))
            else:
                wanted = (n == 533 and "BlockAndReceipts" in names[0] and "FallibleWriter" in names[0])
            if not wanted:
                continue
            body, fields = obj.body(sec, offset, n)
            frame = obj.frame(sec, offset)
            refs.require(frame["range"] == n and frame["lsda"] is frame["personality"] is None, "CIE")
            frame = {k: val.hex() if isinstance(val, bytes) else val for k, val in frame.items()}
            i, pos, end, _, _ = obj._sites[sec, offset]
            relocs = []
            for at, (k, s, add) in sorted(obj.relocations(sec).items()):
                if not offset <= at < offset+n:
                    continue
                delta, compiled = refs.compiled(symbols, obj, s, add, (obj, sec, offset))
                f = dict(offset=at-offset, kind=k, symbol=obj.symbol(s), addend=add,
                         delta=delta, compiled=compiled)
                if compiled.get("pointers"):
                    _, owner, part, value, _, _ = symbols.symbol(obj, s)
                    methods = []
                    for field in compiled["pointers"]:
                        kind, index, plus = owner.relocations(part)[value+field]
                        refs.require(kind == 1 and not plus, "vtable method")
                        d, method = refs.compiled(symbols, owner, index, -4, (obj, sec, offset))
                        refs.require(not d and "function" in method, "vtable reference")
                        methods.append(method)
                    f["methods"] = methods
                relocs.append(f)
            refs.require(tuple((f["offset"], 4) for f in relocs) == fields, "compiler relocation layout")
            output.append(dict(group=group, file=path.name, object_sha256=digest(obj.data), index=sec,
                               names=names, offset=offset, size=n, sha256=digest(body), fields=relocs,
                               body=body.hex(), frame=frame, fde=obj.section(i)[pos:end].hex()))
            print(group, path.name, sec, n, digest(body), "relocations", len(fields), "CFA", len(frame["cfa"])//2)
    return output


def main():
    account, archive, export = map(Path, sys.argv[1:])
    library = refs.placer.library()
    rows = capture("account", sorted(account.glob("libframe.*.o")), library)
    rows += capture("linked", sorted(archive.glob("app.evm_ser.*.o")), library)
    refs.require(sorted(r["size"] for r in rows) == [239, 239, 374, 458, 533, 729], "Rust forms")
    export.write_text(json.dumps(rows, sort_keys=True, indent=2)+"\n")


if __name__ == "__main__":
    main()
