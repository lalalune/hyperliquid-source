"""Locate the unmatched cleanup contract using both ELFs' actual exception tables."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import verify as probe
sys.path.insert(0, str(probe.ROOT / 'tools'))
from unwind_compare_115 import Image, parse_lsda

def encoded(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}

def landing(sites, pc):
    return next((row[2] for row in sites if row[0] <= pc < row[0] + row[1]), None)

def collect():
    target = Image(probe.reader.target_data())
    data = (probe.OUT / 'repro-b/release/task-links-drop').read_bytes()
    _, va, body, relocs = probe.extract(data)
    compiled = Image(data)
    tf, cf = target.frame(probe.START), compiled.frame(va)
    assert landing(tf['sites'], 26) is None
    assert landing(cf['sites'], 26) == 60
    assert tf['cfa'] == cf['cfa']
    # Decode the slow-drop destination from the real dynamic relocation.
    source_dest = probe.reader.target_destinations(data, [{'offset':28}], va)[0]
    target_dest = probe.reader.target_destinations(target.data, [{'offset':28}], probe.START)[0]
    sa = source_dest['dynamic_relocations'][0]['addend']
    ta = target_dest['dynamic_relocations'][0]['addend']
    assert ta == 0x5a8c0f0
    sf, df = compiled.frame(sa), target.frame(ta)
    assert sf['range'] == df['range'] == 30
    sb, tb = compiled.body(sa,30), target.body(ta,30)
    assert sb[:25] == tb[:25] and sb[29:] == tb[29:]
    return dict(target_sha256=probe.reader.TARGET_SHA256,
                target=encoded(tf), compiled=encoded(cf),
                arc_call_offset=26, arc_compiled_destination=source_dest,
                arc_target_destination=target_dest,
                arc_compiled_body=sb.hex(),arc_target_body=tb.hex(),
                arc_compiled_deallocator=probe.reader.target_destinations(data,[{'offset':25}],sa),
                arc_target_deallocator=probe.reader.target_destinations(target.data,[{'offset':25}],ta),
                conclusion='extra compiled cleanup entry covers the Arc slow-drop call; no byte credit')

if __name__ == '__main__':
    result=collect()
    path=probe.HERE/'unwind.json'
    result=json.loads(json.dumps(result))
    if '--write' in sys.argv:
        path.write_text(json.dumps(result,indent=2)+'\n')
    else:
        assert result==json.loads(path.read_text()), 'unwind record drift'
    print(json.dumps(result,indent=2))
