"""Pinned #115 control flow from a successful live greeting through cleanup."""
import hashlib
import importlib.util
import json
import sys
from cases import BASE, tables
from worker import Worker, HERE, SHA256, load_image, sample, gap

CHANNEL = HERE.parent / 'RE-012-node115-gossip-nv-channel'
spec = importlib.util.spec_from_file_location('broadcast', CHANNEL / 'verify.py')
broadcast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broadcast)

REF = {
    0x5a826f6:0x5a8506f, 0x5a82710:0x939ad4, 0x5a827f4:0x5a86db9,
    0x5a83cce:0x64b9570, 0x5a83cd5:0x64e0520, 0x5a83cdf:5,
    0x5a85084:0x5a85131, 0x5a85133:7, 0x5a85136:0x5a888ba,
    0x5a874c0:0x5a88aff, 0x5a874cd:0x5a88aff, 0x5a87666:0x5a87a52,
    0x5a8774c:68, 0x5a87867:0x5a49fd0, 0x5a8786c:68, 0x5a87870:0x5a87cfc,
    0x5a878e6:57, 0x5a878ea:0x5a87d54, 0x5a87930:0x445ff6,
    0x5a879cb:0x64b9228, 0x5a879e2:0x64e0b18, 0x5a879f0:0x5a4b050,
    0x5a87a14:None, 0x5a87a29:None, 0x5a87d39:0x64b9570, 0x5a87d40:0x64e0520,
    0x5a87d4c:6, 0x5a87d4f:0x5a888ba, 0x5a87d5c:0x64e0990,
    0x5a87def:0x93b9a1, 0x5a87dfe:0x67, 0x5a87e67:0x43460d,
    0x5a87e76:0x64e0ae8, 0x5a87eb7:None, 0x5a87ec3:2, 0x5a87ecc:None,
    0x5a87ee0:0x5a4b050, 0x5a87eff:0x5969290, 0x5a87f24:0x5a404e0,
    0x5a87f5b:0x5a4c1e0, 0x5a87f67:1, 0x5a87f77:0x5a888ba,
    0x5a88999:0x5a88a35, 0x5a88a68:0x5a87d03,
}


def evidence(run):
    # Extend the channel packet's FDE and instruction cross-check in memory.
    broadcast.REF.update({k:v for k,v in REF.items() if v is not None})
    broadcast.SLOTS.update({0x64e0520:0x5cf3b90, 0x64e0b18:0x150b310})
    broadcast.TABLES[0x939ad4] = [0x5a82720, 0x5a82ade, 0x5a82aa3, 0x5a827e0]
    result, ops = broadcast.evidence(run)
    for pc, value in REF.items():
        if value is None:
            assert ops[pc].mnemonic == 'lock cmpxchg' and pc in run.machine.seen
    rel = run.image.relative()
    for addr, suffix, line, col in [(0x64b9228, 'node/src/nv_stream.rs', 254, 37),
                                    (0x64b9570, 'tokio/src/task/yield_now.rs', 55, 9)]:
        loc = run.image.location(addr, rel)
        assert loc[0].endswith(suffix) and loc[1:] == (line, col)
        result['locations'][hex(addr)] = loc
    for va, literal in [
        (0x445ff6, b'\x53forward_client_blocks process_client_block_wire error, reconnecting to a new peer: \xc0\0'),
        (0x449fd0, b'\xc0\x0c @@ [round: \xc0\x16] @ [current_node_ip: \xc0\x01]\0'),
        (0x93b9a1, b'ending non-validator after failed client block send')]:
        assert broadcast.read(run.image, va, len(literal)) == literal
    return result, ops


def controls(run, ops):
    before = sample(2)
    rpc = sample(2, replies=['rpc'])
    terminal = sample(2, stop='closed')
    missing = sample(2, owner='0')
    out = {}
    # Change one predicate, discriminant, delay or resume value at a time.
    for pc, case, byte in [
        (0x5a8786c, rpc, 47), (0x5a87870, rpc, None),
        (0x5a878e6, terminal, 56), (0x5a878ea, terminal, None),
        (0x5a87a35, rpc, 0x3fc999999999999a),
        (0x5a85084, before, None), (0x5a85126, before, None),
        (0x5a87666, before, None), (0x5a87fc4, before, None),
        (0x5a883ae, before, None), (0x5a88176, before, None),
        (0x5a83049, before, None), (0x5a82cdd, before, None),
        (0x5a837f4, before, None), (0x5a837fe, before, None),
        (0x5a8300b, gap(41,101,[0,0]), None), (0x5a83020, gap(41,101,[0,0]), None),
        (0x5a87fc4, missing, None),
    ]:
        op = ops[pc]
        raw = bytearray(op.bytes)
        if byte is None:
            assert op.mnemonic.startswith(('j','cmov')) and op.mnemonic != 'jmp'
            raw[raw.index(15)+1 if op.mnemonic.startswith('cmov') or raw[0]==15 else 0] ^= 1
        else:
            raw[-op.imm_size:] = byte.to_bytes(op.imm_size, 'little')
        diff = {pc+i:b for i,b in enumerate(raw) if b != op.bytes[i]}
        assert len(diff) == 1
        baseline = run.trace_case(case, waits=1)
        run.set_code_patch(diff)
        try:
            after = run.trace_case(case, waits=1)
        finally:
            run.set_code_patch({})
        assert baseline != after, hex(pc)
        out[hex(pc) + ('-missing' if case is missing else '')] = dict(
            bytes=raw.hex(), baseline=baseline, changed=after)
    return out


if __name__ == '__main__':
    run = Worker(load_image())
    write = sys.argv[1:] == ['--write']
    counts = tables(run, write)
    result, ops = evidence(run)
    sources = [BASE / 'bodies.tsv', BASE / 'decisions.tsv', HERE / 'decisions.tsv']
    result.update(counts=counts, controls=controls(run, ops), checksums={
        '/'.join(p.parts[-2:]):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources})
    data = (json.dumps(result, indent=2, sort_keys=True) + '\n').encode()
    path = HERE / 'records.json'
    if write:
        path.write_bytes(data)
    assert data == path.read_bytes()
    print(SHA256, counts, result['steps'], 'steps', result['visited'], 'visited',
          len(result['controls']), 'changed outcomes')
