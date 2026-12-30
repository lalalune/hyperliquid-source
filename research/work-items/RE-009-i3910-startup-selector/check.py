"""Static #115 control-flow and receipt checks. Never runs the retained executable."""
import argparse
import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
HOME = WORK / 'RE-009-i3910-home-placement'
sys.path.insert(0, str(WORK / 'RE-012-node115-startup-join-selection-exits'))
import verify as join  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = {
    'src/hl-node/src/cli/evm_checkpoint.rs': '27382b70154acb0a6a8f85d04eb9bd95502b9e2b9119dc12c83a091ac12b0fdb',
    'src/hl-node/src/cli/evm_checkpoint/named.rs': '56139e6c0b820e2dc03a9261b5bfd4ae87918f15e25bf89420d375c8aed195f0',
    'src/hl-node/tests/native_receipt.rs': 'e2256e87b8f94ce0e88abba2d613f59b69c64c21a4e9e7d0de28512cea9b46f4',
    'src/hl-node/tests/native_state.rs': '20c844211df744d51b24998440fbdbb682c3948988c7edfe9bf0c473c3381d73',
}
SCAN, BUILD, MISS = 0x5646a27, 0x5646ba2, 0x5646f73
need = join.need


def check_flow(elf, ops):
    def reachable(start, without=()):
        return join.reach_cut(ops, join.JOIN, join.JOIN_END, start, cut_nodes=without)

    sites = [(0x56469f3, 0x5646aa2), (0x5646a09, 0x5646b07), (0x5646a41, MISS)]
    for event in (0x56469f3, 0x5646a09, SCAN, 0x5646a41, BUILD):
        need(event in reachable(join.JOIN), 'absent required site')
        need(event not in reachable(event + ops[event].size), 'repeat on normal path')
        if event != BUILD:
            need(BUILD not in reachable(join.JOIN, (event,)), 'builder bypasses required site')
    for branch, failure in sites:
        target = join.successors(ops[branch])[0][0]
        need(not {BUILD, SCAN} & reachable(target), 'failure rejoins selection or build')
        need(target == failure, 'wrong failure edge')
    need(MISS not in reachable(0x5646a47), 'selection success reaches missing-row panic')
    need(0x5646f7a in reachable(MISS), 'missing-row panic unreachable')
    # Census of explicit calls in the join FDE on normal paths to BUILD.
    # Reject indirect-register calls on such paths instead of guessing a callee.
    live = reachable(join.JOIN)
    calls = {pc: join.call_target(elf, op)[1] for pc, op in ops.items()
             if op.mnemonic == 'call' and pc in live and BUILD in reachable(pc)}
    need([pc for pc, target in calls.items() if target == join.LOADER] == [SCAN], 'selector count')
    need([pc for pc, target in calls.items() if target == join.BUILDER] == [BUILD], 'builder count')
    return {hex(pc): hex(target) if isinstance(target, int) else target for pc, target in calls.items()}


def check_site(elf, op, expected):
    text = f'{op.mnemonic} {op.op_str}'
    row = [hex(op.address), op.bytes.hex(), text]
    if isinstance(expected, int):
        need(op.mnemonic == 'call', 'missing call')
        kind, value = join.call_target(elf, op)
        need(value == expected, f'unexpected callee {op.address:#x}')
        row += [kind, hex(value)]
    else:
        need(text == expected, f'instruction {row} expected {expected}')
    return row


def failure_of(check, *args):
    try:
        check(*args)
    except join.Fail as exc:
        return str(exc)
    raise ValueError('negative control accepted')


def check_panic(elf, location_op, call, unwrap):
    check_site(elf, call, 0x1680c10)
    location = join.rip_target(location_op, location_op.operands[1])
    name = elf.location(location)
    need(name == 'node/src/gossip_config.rs:439:81', f'unrelated unwrap at {name}')
    op = unwrap[0x1680c17]
    literal = join.rip_target(op, op.operands[1])
    length = unwrap[0x1680c1e].operands[1].imm
    panic = elf.read(literal, length)
    need(panic == b'called `Option::unwrap()` on a `None` value', 'wrong panic text')
    return name, hex(literal), panic.decode()


def validate():
    binary = join.TARGET.read_bytes()
    need(sha256(binary).hexdigest() == SHA == join.DIGEST, 'different executable')
    _, entries, _ = join.fde_extents(binary)
    fdes = {r['start']: r['end'] for r in entries}
    prior = join.derive(binary, fdes)
    expected_prior = json.loads(join.RECORDS.read_bytes())
    expected_prior.pop('corruption_controls')  # separately replayed by the original verifier
    need(json.loads(json.dumps(prior)) == expected_prior, 'join evidence changed')
    elf = join.Elf(binary)
    j = join.decode(elf, join.JOIN, join.JOIN_END)
    calls = check_flow(elf, j)
    selected = json.loads((HOME / 'bindings.json').read_bytes())
    body = (HOME / 'placed.bin').read_bytes()
    need(selected['target_sha256'] == SHA and selected['placed_sha256'] == sha256(body).hexdigest(),
         'unexpected selection witness')
    rec, = [r for r in selected['records'] if r['start'] == join.LOADER]
    off, size = rec['source_offset'], rec['size']
    need(size == 3467 == rec['placed_equal'] and rec['end'] == fdes[join.LOADER], 'selection size')
    need(body[off:off + size] == elf.read(join.LOADER, size), 'selection body differs')
    loader = join.decode(elf, join.LOADER, rec['end'])
    receipt = join.decode(elf, join.GOSSIP, join.GOSSIP_END)
    need(fdes[0x1680c10] == 0x1680c29, 'wrong unwrap FDE')
    unwrap = join.decode(elf, 0x1680c10, fdes[0x1680c10])
    expected = {
        0x2ad9768: 0x1505a50, 0x2ad976e: 'test rax, rax', 0x2ad9771: 'je 0x2ad977b',
        0x2ad9779: 'call qword ptr [rcx]', 0x2ad9fcc: join.JOIN,
        0x56469ef: 'cmp bpl, 0x44', 0x56469f3: 'jne 0x5646aa2',
        0x56469fe: 'mov rbx, qword ptr [r12 + 0x28]', 0x5646a03: 'mov rbp, r14',
        0x5646a06: 'cmp rbx, r14',
        0x5646a09: 'jne 0x5646b07', 0x5646a24: 'mov rdx, rbp', SCAN: join.LOADER,
        0x5646a2c: 'mov rax, qword ptr [rsp + 0x80]', 0x5646a34: 'movabs rcx, 0x8000000000000000',
        0x5646a3e: 'cmp rax, rcx', 0x5646a41: 'je 0x5646f73',
        0x5646a61: 'mov rax, qword ptr [rsp + 0x98]', 0x5646a69: 'mov qword ptr [rsp + 0x50], rax',
        0x5646b55: 'mov rax, qword ptr [rsp + 0x50]', 0x5646b5a: 'mov qword ptr [rsp + 0x158], rax',
        0x5646b8f: 'lea rsi, [rsp + 0x140]', BUILD: join.BUILDER, 0x5646bdb: 0x4e46090,
        0x5646f64: 'lea rdi, [rip + 0xe63895]', 0x5646f6b: 0x1680c10,
        MISS: 'lea rdi, [rip + 0xe63fde]', 0x5646f7a: 0x1680c10,
        0x1680c14: 'mov rdx, rdi', 0x1680c17: 'lea rdi, [rip - 0x121228c]',
        0x1680c1e: 'mov esi, 0x2b', 0x1680c23: 0x1680e60,
        0x59ffa41: 'mov qword ptr [rsp + 0xe8], rdx',
        0x59ffeb4: 'lea rsi, [rip - 0x55b4377]', 0x59ffed6: 0x1500d20,
        0x59ffede: 'je 0x59ffef7', 0x59ffee8: 'je 0x59fff65', 0x59ffef5: 'jmp 0x59fff65',
        0x59fff21: 'mov esi, 2', 0x59fff26: 0x1696b90, 0x59fff38: 0x1500d20,
        0x59fff56: 'test r12b, r12b', 0x59fff63: 'je 0x59fffce',
        0x5a00472: 'mov rbp, qword ptr [rsp + 0xe8]', 0x5a00499: 'lea rax, [r15 + 0x20]',
        0x5a004b0: 'movabs rax, 0x8000000000000000', 0x5a004ba: 'cmp rsi, rax',
        0x5a004bd: 'jne 0x5a0059d', 0x5a004db: 'mov rsi, qword ptr [rax - 0x20]',
        0x5a004df: 'cmp qword ptr [rax - 8], rbp', 0x5a004e3: 'je 0x5a004b0',
    }
    ops = receipt | loader | j | unwrap
    trace = [check_site(elf, ops[pc], value) for pc, value in expected.items()]
    for pc, value in expected.items():
        failure_of(check_site, elf, next(join.MD.disasm(b'\x90', pc)), value)
    literal = join.rip_target(loader[0x59ffeb4], loader[0x59ffeb4].operands[1])
    need(elf.read(literal, 23) == b'\xc0\x14/CHECKPOINT_COMPLETE\x00', 'generic marker')
    name, message_va, message = check_panic(elf, j[MISS], j[0x5646f7a], unwrap)
    other = failure_of(check_panic, elf, j[0x5646f64], j[0x5646f6b], unwrap)
    need(other.endswith('/library/std/src/thread/lifecycle.rs:251:14'), 'unrelated panic control')
    # Preserve the opcode and instruction length. Redirect only rel32 so the
    # wrong path bypasses a required cut, returns to selection, or skips panic.
    controls = {}
    for pc, target in [(0x5646a09, BUILD), (0x5646a41, SCAN), (0x5646a41, 0x5646a47)]:
        op = j[pc]
        data = op.bytes[:-4] + struct.pack('<i', target - pc - op.size)
        replacement = next(join.MD.disasm(bytes(data), pc))
        controls[f'{pc:#x}->{target:#x}'] = failure_of(check_flow, elf, j | {pc: replacement})
    return dict(target_sha256=SHA, selector_body_sha256=rec['target_body_sha256'],
                marker_template=hex(literal), panic_location=name, panic_literal=message_va,
                panic_text=message, rejected_unrelated_panic=other,
                calls_on_paths_to_builder=calls, sites=trace,
                rejected_nops=len(trace), rejected_branch_mutations=controls)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--overlay', type=Path, default=Path('.'))
    args = parser.parse_args()
    for path, expected in SOURCE.items():
        need(sha256((args.overlay / path).read_bytes()).hexdigest() == expected, path)
    trace = validate()
    text = json.dumps(trace, indent=2) + '\n'
    output = HERE / 'trace.json'
    if args.write:
        output.write_text(text, encoding="utf-8")
    need(output.read_text(encoding="utf-8") == text, 'trace mismatch')
    print(SHA, trace['panic_location'])
    print('PASS', trace['panic_literal'], trace['panic_text'])
    print('PASS', trace['rejected_unrelated_panic'])
    print('PASS 3467 selector bytes and no normal path to builder skipping or repeating selection')
    print('Rejected', trace['rejected_nops'], 'NOPs and', len(trace['rejected_branch_mutations']), 'retargeted branches')
