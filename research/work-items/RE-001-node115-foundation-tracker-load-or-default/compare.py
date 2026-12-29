"""Build harness/ and compare its load_or_default instances (and controls) with node #115. Static only.

    python3 -B compare.py WORKDIR > attempt.log

WORKDIR must not exist. The build uses the engine of RE-012-node115-state-encoders (rustc 1.95.0, offline, locked,
ThinLTO, 16 codegen units, the fixed /tmp path that keeps crate hashes stable), once per
configuration in packet.json. Nothing is registered: every pair is
reported with its length, raw-equal bytes, bytes equal outside the compiler's relocation fields and the differing
normalized instructions (rip displacements and direct branch targets masked). Each target is compared with the
closest compiled instance of its function.
"""
import difflib
import json
import re
import sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-state-encoders'))
import engine  # noqa: E402

PAIRS = [  # (target start, symbol pattern, role)
    (0x57d1dc0, r'file_mod_time_tracker.*15load_or_default17h', 'load_or_default::<LatencyJail> (heartbeat_jailing_config)'),
    (0x57d2200, r'file_mod_time_tracker.*15load_or_default17h', 'load_or_default::<GossipConfig> (override_gossip_config.json)'),
    (0x2c7e4d0, r'file_mod_time_tracker.*15load_or_default17h', 'load_or_default::<IpOverrides> (node.rs:303:96 callers)'),
    (0x16e5710, r'file_mod_time_tracker.*15load_or_default17h', 'load_or_default::<EvmRpcConfig> (expensive_call_limiter.rs:46:98 caller, round 7)'),
    (0x16e5ba0, r'reload_if_changed', 'reload_if_changed::<EvmRpcConfig> (round 7)'),
    (0x1740070, r'14read_from_file17h', 'read_from_file::<EvmRpcConfig> (round 7)'),
    (0x57d25e0, r'file_mod_time_tracker.*4load17h', 'load::<GossipConfig> (out of line, also called by 0x5644c40)'),
    (0x57d37c0, r'reload_if_changed', 'control: reload_if_changed::<LatencyJail>, registered by RE-012'),
    (0x50dce20, r'14read_from_file17h', 'control: read_from_file::<LatencyJail>, registered by RE-012'),
]
md = Cs(CS_ARCH_X86, CS_MODE_64)


def norm(code):
    out = []
    for x in md.disasm(bytes(code), 0):
        s = re.sub(r'rip( [+-] 0x[0-9a-f]+)?', 'rip+X', x.mnemonic + ' ' + x.op_str)
        if x.mnemonic == 'call' or x.mnemonic.startswith('j'):
            s = re.sub(r'0x[0-9a-f]+$', 'T', s)
        out.append(s)
    return out


def main():
    work = Path(sys.argv[1])
    packet = json.loads((HERE / 'packet.json').read_text(encoding="utf-8"))  # round 6: every configuration of the packet
    funcs = engine.build(HERE, work, {'configurations': packet['configurations']})
    image = engine.Image(engine.S.NODE.read_bytes())
    for start, pattern, role in PAIRS:
        target = image.body(start)
        best = None
        for configuration, name, body, fields, _ in funcs:
            if not re.search(pattern, name):
                continue
            x, y = norm(target), norm(body)
            diff = [l for l in difflib.unified_diff(x, y, lineterm='', n=0) if l[:1] in '+-' and l[:3] not in ('---', '+++')]
            if best is None or (len(diff), abs(len(body) - len(target))) < best[0]:
                best = (len(diff), abs(len(body) - len(target))), name, body, fields, x, y, configuration
        (ndiff, _), name, body, fields, x, y, configuration = best
        masked = {f['offset'] + i for f, _ in fields for i in range(4)}
        same_len = len(body) == len(target)
        raw = sum(a == b for a, b in zip(body, target)) if same_len else None
        outside = (sum(a == b for i, (a, b) in enumerate(zip(body, target)) if i not in masked), len(body) - len(masked)) if same_len else None
        accepted = same_len and outside[0] == outside[1] and engine.check(image, start, body, fields) is not None
        print(f'{start:#x} {role}')
        print(f'    node {len(target)} B {len(x)} insns | ours [{configuration}] {engine.S.short(name)} {len(body)} B {len(y)} insns | '
              f'differing normalized lines {ndiff} | raw equal {raw} | equal outside relocation fields {outside} | accepted {accepted}')
        for line in difflib.unified_diff(x, y, 'node', 'ours', lineterm='', n=1):
            print('       ', line)


if __name__ == '__main__':
    main()
