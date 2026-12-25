"""Independent physical receiver offsets and Serde type diagnostics."""
from pathlib import Path
import struct
import sys
import capstone as cs
from blind import WITHHOLD, body, digest, need

# Use the older instruction assertions only on this packet's redacted ELF.
sys.path.insert(0, str(Path('research/work-items/RE-009-i3910-fieldtypes43')))
from image import View, arg, dest, rip, text
from reader import diagnostics
from writer import fields


class Masked(View):
    def __init__(self, image):
        self.elf = image
        self.decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.decoder.detail = True
        self.fns, self.program, self.body = {}, {}, {}
        self.reads, self.calls, self.slots = {}, {}, {}

    def instructions(self, p):
        if p not in self.program:
            need(p in self.elf.fdes, 'erased or absent FDE')
            end = self.elf.fdes[p]['end']
            need(all(end <= a or p >= a+n for a, n in WITHHOLD.items()), 'erased overlap')
            raw = body(self.elf, p)
            code = list(self.decoder.disasm(raw, p))
            need(code and code[-1].address+code[-1].size == end, 'short decode')
            self.program[p] = {i.address: i for i in code}
            self.fns[p] = dict(size=len(raw), sha256=digest(raw))
            self.body[p] = raw
        return self.program[p]

    def lea(self, p, off):
        i = self.at(p, p+off)
        need(i.mnemonic == 'lea' and rip(i), 'LEA boundary')
        return rip(i)


def arm(v, root, load, dispatch, j, name, result):
    # Recover the key from the duplicate path. On the other path take the
    # cached-marker branch to the first payload call, checking all boundaries.
    get = v.at(root, root+load)
    base = rip(get)
    reg = get.op_str.split(',')[0]
    need(get.mnemonic == 'lea' and base, 'switch table')
    seq = list(v.following(root, root+dispatch, 3))
    need(list(map(text, seq)) == [f'movsxd rax, dword ptr [{reg} + rax*4]',
                                  f'add rax, {reg}', 'jmp rax'], 'dispatch')
    entry = base + struct.unpack('<i', v.literal(base+4*j, 4))[0]
    branch = next(i for i in v.following(root, entry, 4) if i.mnemonic in ('je', 'jne'))
    error = dest(branch)
    v.key(root, error, name)
    need(arg(list(v.following(root, error, 3))[2]) == len(name), 'key length')
    pc = branch.address + branch.size
    for _ in range(30):
        i = v.at(root, pc)
        if i.mnemonic == 'call':
            break
        pc = dest(i) if i.mnemonic in ('jne', 'jmp') else pc+i.size
    v.edge(root, pc, result)
    return dict(key=name, root=hex(root), table=hex(base), index=j, entry=hex(entry),
                duplicate=hex(error), call=hex(pc), target=hex(result))


def wire(v):
    classes = diagnostics(v)
    U, I, F = (int(classes[key][0], 16) for key in ('u64', 'usize', 'f64'))
    v.edge(0x45a9070, 0x45a9070+133, int(classes['a nonzero u64'][0], 16))
    limits = 'total_oi_cap2 oi_sz_cap_per_perp max_transfer_ntl2 max_under_initial_margin_transfer_ntl2 daily_px_range max_n_users_with_positions'.split()
    reserve = ['spot', 'order_ntl', 'max_px', 'ema']
    hil = ['m', 'half_life', 'max_slippage', 'max_n_depositors']
    entries = []
    for j, name, reader in [(8, 'bridge2', 0x30f5f90), (27, 'pvs', 0x31a1270),
                            (36, 'reserve_accumulators', 0x3302c50),
                            (42, 'default_hip3_limits', 0x30dc610), (51, 'hil', 0x30b6530)]:
        entries.append(arm(v, 0x2fd7260, 484, 0x658, j, name, reader))
    v.edge(0x3302c50, 0x3302c50+309, 0x3732520)
    v.edge(0x3732520, 0x3732520+283, 0x3127230)
    for p, load, switch, names, expected in [
        (0x30dc610, 661, 668, limits, [U, U, U, U, 0x45a9070, I]),
        (0x30b6530, 337, 547, hil, [0x2f37930, 0x4514e70, F, I]),
        (0x3127230, 672, 679, reserve, [I, 0x2f48650, F, 0x32fb020]),
    ]:
        for j, key in enumerate(names):
            entries.append(arm(v, p, load, switch, j, key, expected[j]))
    bridge = 'last_pruned_deposit_block_number'
    count = 'n_reserve_deployments_used'
    entries.append(arm(v, 0x30f5f90, 431, 2545, 12, bridge, U))
    entries.append(arm(v, 0x30d6480, 812, 819, 2, count, I))

    entries.append(arm(v, 0x3309630, 0x2f9, 0x300, 8, 'pma', 0x2f76320))
    entries.append(arm(v, 0x3309630, 0x2f9, 0x300, 20, 'mbs', 0x2f59a60))
    v.edge(0x31a1270, 0x31a149f, 0x31a2351, 'je')
    v.key(0x31a1270, 0x31a2354, 'ptc')
    v.edge(0x31a1270, 0x31a1a2a, 0x31a236b, 'je')
    v.key(0x31a1270, 0x31a236e, 'mptc')

    # Both the map and sequence readers use the same Rust newtype spelling.
    for p, labels in [
        (0x31a1270, [(0x31a14b0, 0x31a14a5, 0x31a14b7), (0x31a1a3b, 0x31a1a30, 0x31a1a42),
                     (0x31a1aae, 0x31a1ab8, 0x31a1ac0), (0x31a1adf, 0x31a1ae9, 0x31a1af1)]),
        (0x3309630, [(0x3309fbd, 0x3309fad, 0x3309fc4)]),
        (0x3127230, [(0x3127230+995, 0x3127230+985, 0x3127230+1002),
                     (0x3127230+4992, 0x3127230+5007, 0x3127230+5015)])
    ]:
        name, method = ('Ntl', 0x2f48650) if p == 0x3127230 else ('UsdcNtl', 0x2f59a60)
        for lea, width, call in labels:
            v.key(p, lea, name)
            v.check(p, width, f'mov ecx, {len(name)}')
            v.edge(p, call, method)
    v.key(0x3309630, 0x330a27d, 'UsdcNtli')
    v.check(0x3309630, 0x330a26d, 'mov ecx, 8')
    v.edge(0x3309630, 0x330a284, 0x2f76320)

    pool = fields(v)
    need(pool['pma']['offset'] == '0x128' and pool['mbs']['offset'] == '0x140', 'BolePool sources')
    v.edge(0x5678310, 0x5678353, 0x4e386d0)
    v.check(0x4e386d0, 0x4e38914, 'mov byte ptr [rax + rsi], 0xd3')
    v.edge(0x5673c40, 0x5673c83, 0x57d00b0)
    v.edge(0x57d00b0, 0x57d0184, 0x57d08e0)
    v.check(0x57d08e0, 0x57d090b, 'mov byte ptr [rcx + rax], 0xcf')

    # Named writers independently expose field origins in receiver order.
    schemas = [
        (0x549c1a0, limits, [84, 130, 176, 218, 252, 293],
         [(80, 'lea rcx, [rbx + 8]'), (126, 'lea rcx, [rbx + 0x10]'),
          (172, 'lea rcx, [rbx + 0x18]'), (214, 'lea rcx, [rbx + 0x20]'),
          (269, 'mov rcx, rbx'), (289, 'add rbx, 0x28'), (310, 'mov rcx, rbx')]),
        (0x58de770, reserve, [84, 130, 176, 214],
         [(80, 'lea rcx, [rbx + 0x30]'), (126, 'lea rcx, [rbx + 0x38]'),
          (172, 'lea rcx, [rbx + 0x40]'), (293, 'mov rdi, rbx')]),
        (0x5677610, hil, [167, 261, 393, 474],
         [(155, 'movzx ebp, byte ptr [r15 + 0x20]'), (291, 'cmp dword ptr [r15], 1'),
          (297, 'movsd xmm0, qword ptr [r15 + 8]'), (380, 'movsd xmm0, qword ptr [r15 + 0x10]'),
          (463, 'mov r15, qword ptr [r15 + 0x18]')]),
        (0x5b065e0, ['mptc', 'ptc'], [122, 182],
         [(148, 'mov rdx, qword ptr [r15]'), (208, 'mov rdx, qword ptr [r15 + 8]')]),
        (0x549b410, [count], [274], [(264, 'mov r12, qword ptr [r15]')]),
        (0x5b6b0f0, [bridge], [30], [(40, 'mov edx, 0x20')]),
    ]
    writes = {}
    for p, keys, labels, checks in schemas:
        for name, off in zip(keys, labels, strict=True):
            v.key(p, p+off, name)
        for off, op in checks:
            v.check(p, p+off, op)
        writes[hex(p)] = checks
    v.check(0x5afb950, 0x5afb950+908, 'mov rdx, qword ptr [r14 + 0x1d0]')
    v.edge(0x5afb950, 0x5afb950+921, 0x5b6b0f0)
    v.edge(0x5677610, 0x5677610+438, 0x4e380c0)
    v.edge(0x5677610, 0x5677610+511, 0x57d00b0)
    return dict(arms=entries, writers=writes, diagnostics=classes, pool_pair=[pool[k] for k in ('pma', 'mbs')])
