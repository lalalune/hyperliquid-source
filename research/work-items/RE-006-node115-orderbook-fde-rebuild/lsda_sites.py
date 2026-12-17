# SPDX-License-Identifier: MIT
"""Print the LSDA call-site table of one node #115 FDE (start, end, landing pad, action).

Usage from the repo root:
    python3 research/work-items/RE-006-node115-orderbook-fde-rebuild/lsda_sites.py 0x2c3cf30
Static read of artifacts/node/115/hl-node; reuses the decoders of tools/foundation_lsda_call_site.py.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import foundation_lsda_call_site as L  # noqa: E402


def sites(addr):
    data = (ROOT / L.TARGET).read_bytes()
    sec = {s['name']: s for s in L.parse_sections(data)}
    eh, gcc = sec['.eh_frame'], sec['.gcc_except_table']
    _, fdes = L.walk_eh_frame(data[eh['offset']:eh['offset'] + eh['size']], eh['va'])
    gb = data[gcc['offset']:gcc['offset'] + gcc['size']]
    for f in fdes:
        if f['entry'] == addr:
            rec = L.decode_lsda(gb, f['lsda']['value'], gcc['va'])
            out = []
            for c in rec['call_sites']:
                s = addr + c['start_offset']
                lp = c['landing_pad']
                lp = None if lp is None or int(lp, 16) == 0 else addr + int(lp, 16)
                out.append((s, s + c['byte_length'], lp, c['action']))
            return out
    raise SystemExit(f'no FDE at {addr:#x}')


if __name__ == '__main__':
    a = int(sys.argv[1], 16)
    for s, e, lp, act in sites(a):
        print(f'{s:#x}..{e:#x} landing_pad={lp and hex(lp)} action={act}')
