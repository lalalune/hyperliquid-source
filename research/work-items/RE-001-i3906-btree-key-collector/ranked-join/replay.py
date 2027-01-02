# SPDX-License-Identifier: MIT
"""Resolve both join contexts through the actual ranked worker edges."""
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
w = runpy.run_path(str(here.parent / "ranked-worker/replay.py"))
read = w["read"]


def edge(row, offset):
    field, = [r for r in row[2] if r["offset"] == offset]
    return field["symbol"].removeprefix(".text.")


def collect(test):
    symbols = w["build"](test)
    rows = w["select"](symbols)
    for parent, offset in [(5, 124), (4, 246), (4, 868), (3, 129)]:
        name = edge(rows[parent], offset)
        rows.append((name, *symbols[name]))
    return rows


def repeat():
    built = collect(True)
    if not (built == collect(False)):
        raise AssertionError()
    print("RE-001 #3906 node #115", w["m"]["digest"], "two builds agree, two Rust tests passed")
    if not ("join_context" in built[4][0] and "join_context" in built[7][0]):
        raise AssertionError()
    if not ("execute" in built[5][0] and "JobResult" in built[6][0]):
        raise AssertionError()
    for i, offsets in [(4, (421, 246, 868)), (7, (424, 249, 853))]:
        if not ([edge(built[i], off) for off in offsets] == [built[j][0] for j in (0, 8, 9)]):
            raise AssertionError()
    if not (built[4][0] != built[7][0]):
        raise AssertionError()
    if not (read(0x79c467, 54, ".rodata") == b"assertion failed: injected && !worker_thread.is_null()"):
        raise AssertionError()
    for parent, a, j, target in [(1,0x3b92090,80,0x3b88f90),(2,0x3b90b30,150,0x3719c50),
                                 (2,0x3b90b30,500,0x3d08c30)]:
        if not (edge(built[parent], j) == built[{80:4,150:5,500:6}[j]][0]):
            raise AssertionError()
        if not (a+j+4+int.from_bytes(read(a+j,4),"little",signed=True) == target):
            raise AssertionError()
    # The cold injection callback is a separate specialization.
    if not (len(built[10][1]) == 729):
        raise AssertionError()
    import json
    import subprocess
    import sys
    frames = subprocess.check_output(["readelf", "-wf", w["m"]["node"]], text=True)
    frame, = [s for s in frames.splitlines() if " FDE " in s and "pc=000000000371e650..000000000371e7f5" in s]
    name, body, rels = built[10]
    if not (read(0x3f13fd0+129, 4) == (0x371e650-0x3f13fd0-133).to_bytes(4, "little", signed=True)):
        raise AssertionError()
    record = dict(target_sha256=w["m"]["digest"], frame=frame, symbol=name, source=body.hex(),
                  target=read(0x371e650,421).hex(), source_relocations=rels)
    output = json.dumps(record, indent=2) + "\n"
    path = here/"cold-mismatch.json"
    if sys.argv[1:] == ["--emit"]:
        path.write_text(output)
    else:
        if not (path.read_text() == output):
            raise AssertionError()
    print("Cold callback excluded: 729 source bytes vs 421 target bytes")
    return built


if __name__ == "__main__":
    built = repeat()
    prefix = [0x432be90,0x371ee00,0x3ebd810,0x432bd30,0x432c0c0,0x64e6ca0,0x35c5a20,
              0x64e6ca8,0x79c43f,0x6465548,0x64df730,0x64e6cb0,0x6486948,0x64df848]
    suffix = [0x64df848,0x6486960,0x64df870,0x64dfe88,0x64dfe90,-0x460,-0x460,0x64e6cb8,0x4591b90]
    specs = [
        (4, "worker join_context", 0x3b88f90, 1187, prefix+[0x6474538]+suffix+
         [0x3d11c00,0x4591b90,0x63f0a50,0x64df4c0]),
        (5, "cross-pool StackJob::execute", 0x3719c50, 549, [-0x488,0x35cb150,0x36da370,
         0x5bc0de0,0x64e0be0,0x79c467,0x64655a8,0x64df730,0x646a318,0x64df830,0x64e0be0,
         0x64df4c0,0x64e6fb8,0x64df4c0,0x64dfe88,0x64dfe90,-0x460,-0x460]),
        (6, "cross-pool JobResult drop", 0x3d08c30, 426, [0x64df4a0]*4+[0x63f0a50]),
        (7, "injected join_context", 0x35cb150, 1246, prefix+[0x6465578]+suffix+
         [0x36e0340,0x64df4c0,0x63f0a50,0x64df4a0])]
    slots = {0x64e6ca0:0x5bbebc0,0x64e6ca8:0x5bc0d90,0x64df730:0x1680e60,0x64e6cb0:0x5bbbb60,
             0x64df848:0x1681e40,0x64df870:0x1681dc0,0x64dfe88:0x5bb19f0,0x64dfe90:0x6500090,
             0x64e6cb8:0x5bc0aa0,0x64df4c0:0x1680cab,0x64e0be0:0x5bc2520,0x64df830:0x1680c10,
             0x64e6fb8:0x5bbf660,0x64df4a0:0x635de30}
    counters = (0x430907,"rayon-core/src/sleep/counters.rs",258,9)
    locations = {0x6465548:(0x43bbaf,"rayon-core/src/job.rs",230,32),
                 0x64655a8:(0x446b4e,"rayon-core/src/registry.rs",546,17),
                 0x646a318:(0x43bbaf,"rayon-core/src/job.rs",119,46),
                 0x6486948:(0x4355b7,"crossbeam-deque/src/deque.rs",64,33),
                 0x6486960:(0x4355b7,"crossbeam-deque/src/deque.rs",407,29),
                 0x6474538:counters,0x6465578:counters}
    w["measure"](here, specs, slots, locations, built)
