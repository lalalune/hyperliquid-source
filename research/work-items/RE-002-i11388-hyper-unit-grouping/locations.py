#!/usr/bin/env python3
"""locations.py HYPER_FORK_SRC [--generate] : which source form explains each z_forks/hyper-fork Location of #115.

HYPER_FORK_SRC is the unpacked hyper 0.14.16 `src` with the known fork patch. Every panic, tracing and overflow
Location of the fork is read from the pinned binary. For the files in FORMATTED the text at line:column is compared
in the published form and after rustfmt with CONFIG. The other files are listed with the published form.
"""
import collections
import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census  # noqa: E402

CONFIG = "max_width=120,use_small_heuristics=Max,imports_granularity=Crate"
FORMATTED = {  # call or operation at each #115 location
    "body/body.rs": {(511, 27): "unreachable!(", (547, 73): 'expect("just sent Ok")'},
    "common/buf.rs": {(42, 43): "[0]", (63, 13): "vecs +=", (63, 49): "[vecs..]"},
    "common/exec.rs": {(46, 21): "tokio::task::spawn("},
    "common/lazy.rs": {(69, 17): "unreachable!()", (71, 18): "unreachable!("},
    "error.rs": {(385, 43): 'expect("h2::Error::is_io")'},
    "service/oneshot.rs": {(60, 35): "unreachable!()", (67, 22): "unreachable!()"},
    "upgrade.rs": {(217, 9): "trace!("},
}


def target_locations(t):
    out = collections.defaultdict(set)
    for at, ptr in t.relative.items():
        row = t.read(at + 8, 16)
        if row is None:
            continue
        n, line, col = struct.unpack("<QII", row)
        if 5 < n < 200 and 0 < line < 20000 and 0 < col < 400:
            path = t.read(ptr, n)
            if path and b"z_forks/hyper-fork/src/" in path and path.endswith(b".rs"):
                out[path.decode().split("hyper-fork/src/")[1]].add((line, col))
    return {k: sorted(v) for k, v in sorted(out.items())}


def text_at(source, line, col):
    rows = source.split("\n")
    return rows[line - 1][col - 1:] if line <= len(rows) else ""


def main():
    src = Path(sys.argv[1])
    rows = target_locations(census.match.Target())
    assert all(rows[k] == sorted(v) for k, v in FORMATTED.items()), "a listed file has other locations in #115"
    doc = {}
    for name, sites in rows.items():
        plain = (src / name).read_text()
        doc[name] = {"form": "formatted" if name in FORMATTED else "published", "sites": []}
        if name in FORMATTED:
            done = subprocess.run(["rustup", "run", "nightly-2025-03-01", "rustfmt", "--edition", "2018", "--config", CONFIG],
                                  input=plain, capture_output=True, text=True, check=True).stdout
            for site, want in FORMATTED[name].items():
                assert text_at(done, *site).startswith(want), (name, site)
                assert not text_at(plain, *site).startswith(want), (name, site)
            plain = done
        doc[name]["sites"] = [[*s, text_at(plain, *s)[:20]] for s in sites]
        print("%-24s %3d sites, %s form" % (name, len(sites), doc[name]["form"]))
    out = json.dumps(doc, indent=1) + "\n"
    if "--generate" in sys.argv:
        (HERE / "locations.json").write_text(out)
    assert (HERE / "locations.json").read_text() == out
    print("%d sites in %d formatted files need the formatted form; %d sites in %d other files" % (
        sum(map(len, FORMATTED.values())), len(FORMATTED), sum(len(v["sites"]) for k, v in doc.items() if k not in FORMATTED),
        len(doc) - len(FORMATTED)))


if __name__ == "__main__":
    main()
