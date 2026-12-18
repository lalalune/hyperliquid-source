#!/usr/bin/env python3
"""Require a fresh comparison to reject a mutated relocation offset. MIT."""
import argparse
import contextlib
import copy
import io
import json
import os
import sys
import tempfile

import compare


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps")
    parser.add_argument("object")
    args = parser.parse_args()

    relocations = copy.deepcopy(compare.load_json(compare.RELS))
    relocations[0]["offset"] += 4
    original_rels = compare.RELS
    output = io.StringIO()
    with tempfile.TemporaryDirectory() as directory:
        mutated = os.path.join(directory, "u64-relocations.json")
        with open(mutated, "w") as stream:
            json.dump(relocations, stream, indent=1)
            stream.write("\n")
        try:
            compare.RELS = mutated
            with contextlib.redirect_stdout(output):
                result = compare.main([args.deps, args.object])
        finally:
            compare.RELS = original_rels

    if result != 1 or "fresh u64 relocations differ" not in output.getvalue():
        sys.stderr.write(output.getvalue())
        raise SystemExit("offset mutation was not rejected for the expected reason")
    print("offset mutation: rejected (fresh u64 relocations differ)")


if __name__ == "__main__":
    main()
