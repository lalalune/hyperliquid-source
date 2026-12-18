"""RE-005 #3912. Cross-check the complementary Action writer cohort."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-action-unwind-2407270'))
import frames
from frames import links, require, rust

PEERS = links.HERE
EXTRA = [('INLINE16', 'inline-maps', 16), ('DEFAULT12', '', 12),
         ('INLINE4', 'inline-maps', 4)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.build, 'writing requires a fresh build')
    # Use the archived unlinked bodies, never the first round's placed code.
    previous = json.loads((PEERS / 'comparison.json').read_bytes())
    links.WITNESSES = {r['start'] for r in previous['records']}
    links.BUILDS = EXTRA
    if args.build:
        extra = links.compile_sources(args.build)
    else:
        extra = json.loads((HERE / 'symbols.json').read_bytes())
    original = json.loads((PEERS / 'symbols.json').read_bytes())
    frames.SYMS = {k: v for k, v in extra.items() if k not in original}
    require(set(map(int, frames.SYMS)) == set(previous['no_build_match']), 'incomplete rebuild')
    objs = (frames.collect([args.build / name for name, _, _ in EXTRA]) if args.build
            else json.loads((HERE / 'objects.json').read_bytes()))
    unwind = frames.check(objs)
    prior = json.loads((frames.HERE / "comparison.json").read_bytes())
    require(set(unwind["summary"].pop("unresolved")) == {r["start"] for r in prior["records"]},
            "unwind sets do not partition the writers")
    for k, v in extra.items():
        original.setdefault(k, []).extend(v)
    doc, data = links.measure(original)
    require(len(links.WITNESSES) == 50 and len(doc['records']) == 25 and not doc['no_build_match'],
            'wrong partition')
    require(links.WITNESSES.isdisjoint(r['start'] for r in doc['records']), 'writer overlap')
    for name, content in [('symbols.json', links.encode(extra)), ('objects.json', links.encode(objs)),
                          ('unwind.json', links.encode(unwind)), ('comparison.json', links.encode(doc)),
                          ('placed.bin', data)]:
        if args.write:
            (HERE / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, name + ' differs')
    print(rust.SHA, json.dumps(doc['summary'], sort_keys=True))
    print('Additional frames', json.dumps(unwind['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
