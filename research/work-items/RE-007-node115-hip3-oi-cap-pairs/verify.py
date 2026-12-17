#!/usr/bin/env python3
"""RE-007 #3920: re-derive the node #115 Hip3 `asset_to_oi_cap` wire form.

Static only. The script reads the pinned ELF bytes, takes function extents
from `.eh_frame` through tools/fde_extents.py and decodes the listed bodies
with Capstone. It never executes or emulates the captured node.

Claim checked in all three serializer copy families:
  schema+0x30 -> field helper: key `asset_to_oi_cap` only when writer[+0x1b] != 0
  -> map loop: ARRAY header (never a map header) with the entry count
  -> per entry: 0x92 unless writer[+0x1c] == 2, then key stage, value stage, end stage
  -> key/value stage on a streaming state: uint(*(u64 *)item)
  -> array header 0x90|n / 0xdc be16 / 0xdd be32; uint fixint/0xcc/0xcd/0xce/0xcf.
"""
import argparse
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_DELTA = 0x1000  # .text VA 0x1419300 is file offset 0x1418300

# role -> ((start, FDE end) for copy 1, 2, 3)
BODIES = {
    'schema': ((0x2bc17c0, 0x2bc1bd5), (0x449ef90, 0x449f3a5), (0x549c580, 0x549c996)),
    'oi_field': ((0x2ce96a0, 0x2ce983f), (0x44f7950, 0x44f7aef), (0x5676d60, 0x5676eff)),
    'map_loop': ((0x2202220, 0x220254f), (0x4151980, 0x4151c9f), (0x52c5a70, 0x52c5d9f)),
    'array_header': ((0x25e7c10, 0x25e7d33), (0x3d50540, 0x3d50663), (0x57cee80, 0x57cefa3)),
    'normaliser': ((0x25eab50, 0x25eab9e), (0x3d52310, 0x3d5235e), (0x57d0b20, 0x57d0b6e)),
    'entry': ((0x22877f0, 0x2287928), (0x41bf660, 0x41bf798), (0x5315e20, 0x5315f58)),
    'key_stage': ((0x2296160, 0x229629f), (0x41cfc10, 0x41cfd4f), (0x53206b0, 0x53207ef)),
    'value_stage': ((0x2296fa0, 0x22970df), (0x41d06f0, 0x41d082f), (0x5320130, 0x532026f)),
    'end_stage': ((0x22999e0, 0x2299b24), (0x41d4150, 0x41d4294), (0x5325140, 0x5325284)),
    'uint': ((0x25e9f10, 0x25ea295), (0x3d51450, 0x3d517d5), (0x57cfd20, 0x57d00a5)),
}
# SHA-256 of each FDE body, keyed by start VA (copies 1, 2 and 3 of each role).
BODY_SHA256 = {
    0x2bc17c0: '7c1af1def05b0999223904bba312d6293d579c0239e99136978ccbdd8005e407',
    0x449ef90: '59a62ae6b66ae81a518510799b161322b4dcd196c1e993ade495d0410dddda49',
    0x549c580: '414cb8a6f6f1af727e0ce6c9847fe7993531add1eb2d60270e53aa504f9695e7',
    0x2ce96a0: 'f944455cc0907c92fbef15f6fac416f5026c149c298441aa7011d245d8e82845',
    0x44f7950: 'd0f395ba5d735b09d269f277d83a44c06a423dba883f2cab77cf5ccf13204797',
    0x5676d60: '400d445b5da8aa9a2502dfa8ec724c76e3b73d953f4269218e34b375cc0ed35e',
    0x2202220: '193f5c9204ae79688f2e9f3e071b9040ecdedfa1459dd0abe15ba827aacd49fd',
    0x4151980: 'a51bd19816b9879a55113cea106905f7d9194a6e3e2dfe4ae63d2ac0105152a0',
    0x52c5a70: 'fae45e1bd56294d5f1aef079b3ec70dfa2de1f68af3beb44a8a29e56afcb5867',
    0x25e7c10: '936ac59824f36520751eb99036269f16fe4dc45e1cd65576285957e875b250a3',
    0x3d50540: 'bcd351b7daae75aeb38a0fb2f07249164eca15754d88f8d5afd8756ac4422528',
    0x57cee80: 'dfc1c26d9967012473b21ac999e66c88990c49ba0f3fd7967d1fb1b2b71e0d38',
    0x25eab50: '97a69885f4ce8f473e5c0139e173b3c35bbee945b4519ffa9ad5d7e5bdbe1aaa',
    0x3d52310: '97a69885f4ce8f473e5c0139e173b3c35bbee945b4519ffa9ad5d7e5bdbe1aaa',
    0x57d0b20: '97a69885f4ce8f473e5c0139e173b3c35bbee945b4519ffa9ad5d7e5bdbe1aaa',
    0x22877f0: '3831a9f39c902a925820436c48d865b144b28c56da7981d1296b7430a00ebb83',
    0x41bf660: 'eb4dba0dc2a428717523b02ce7c751433a66cd7d6c5f3b0d5f0f60cb9d32ab33',
    0x5315e20: 'b65270ca59968080f887951c5346d75eab7a28cb0d1149363370d89d11a7699d',
    0x2296160: '92f09d06ab26779e136f8e2a9b512f5086590aef4a5dc2a8422ba28a1d1c0dd5',
    0x41cfc10: 'f1a4a582f2aaac5208335f52382186df30fd8217a09ec96301a63659e14835ff',
    0x53206b0: '4731b110c2d904f290f2f82a1ae1053202fb7e6d272f2602f5a8bc2e34142d42',
    0x2296fa0: '82aa9856f3e2e47fe92d92b836881bc99d7b9f41f0b9c228950aff2cb51cb799',
    0x41d06f0: '4ebb1c7e99373ffed9659ec28fea8aae8f6ff3dba02e24372e2e4900a8347ce9',
    0x5320130: 'df0aa500a700537cde9c05b5b3ad9629c6711f272e63b791f6c2fc4317a31b56',
    0x22999e0: '57e6c03d90494f92b511b831039c9aaba3a4f404294502de577f7ab85ec37c6d',
    0x41d4150: 'f5518c65117b44db07a391a1364b7e8e2b469ca7b3a1de37d4a2b47cf377749e',
    0x5325140: '2ec619ae2ca3701034ba78d47fdc449a3db15baecc47e32bc7b678184787d7ed',
    0x25e9f10: 'b0338053ae3e0ba94c5822ff4a24ce6c121e7db2b3781a4967d9bcb8870d3a9f',
    0x3d51450: 'a3e11114e95fb6a85bbe334594156a4d1e0a1b4e9e61dae30ebff98d84fc2d96',
    0x57cfd20: '87cb35043bdcbf4b393c93b321dc308100eb4ee02e3757120cddfa5abeea6716',
}
# Map-header writers of the enclosing Main/Hip3 serializers (role `maph` in
# dex-registry-main-hip3-state-codec-115/callee-roles.tsv). A map loop that
# called one of these would emit 0x80|n; none of them may be a map-loop callee.
MAP_HEADERS = (0x25e7540, 0x3d4f9a0, 0x57cdfd0)
UNWIND_RESUME = 0x63f0a50

# Facts at the same offset in every copy. `{name}` is the copy's body start
# of that role; `{+0xNN}` is this body's start plus NN.
REL_FACTS = [
    # schema record field helper for `asset_to_oi_cap`
    ('oi_field', 0x009, 'cmp byte ptr [rsi + 0x1b], 0'),
    ('oi_field', 0x00d, 'je {+0x60}'),
    ('oi_field', 0x023, 'mov byte ptr [rcx + rax], 0xaf'),
    ('oi_field', 0x03b, 'movabs r8, 0x7061635f696f5f6f'),
    ('oi_field', 0x045, 'mov qword ptr [rcx + rax + 7], r8'),
    ('oi_field', 0x04a, 'movabs r8, 0x6f745f7465737361'),
    ('oi_field', 0x054, 'mov qword ptr [rcx + rax], r8'),
    ('oi_field', 0x058, 'add rax, 0xf'),
    ('oi_field', 0x0e1, 'mov r10d, 2'),
    ('oi_field', 0x118, 'lea rdx, [rsp + 8]'),
    ('oi_field', 0x11d, 'call {map_loop}'),
    ('oi_field', 0x145, 'mov r15, rsi'),
    ('oi_field', 0x156, 'mov rsi, r15'),
    ('oi_field', 0x17e, 'mov r15, rsi'),
    ('oi_field', 0x18f, 'mov rsi, r15'),
    # array header and its marker normaliser
    ('array_header', 0x008, 'mov ebx, edx'),
    ('array_header', 0x010, 'cmp edx, 0x10000'),
    ('array_header', 0x016, 'setb al'),
    ('array_header', 0x019, 'xor al, 0xdd'),
    ('array_header', 0x01b, 'cmp edx, 0x10'),
    ('array_header', 0x021, 'mov ebp, 0x90'),
    ('array_header', 0x026, 'cmovae ebp, eax'),
    ('array_header', 0x029, 'mov edi, ebp'),
    ('array_header', 0x02b, 'mov esi, edx'),
    ('array_header', 0x02d, 'call {normaliser}'),
    ('array_header', 0x03f, 'mov byte ptr [rcx + rsi], al'),
    ('array_header', 0x049, 'cmp bpl, 0xdd'),
    ('array_header', 0x053, 'cmp eax, 0xdc'),
    ('array_header', 0x05d, 'rol r12w, 8'),
    ('array_header', 0x06e, 'mov word ptr [rcx + rsi], r12w'),
    ('array_header', 0x07c, 'bswap r12d'),
    ('array_header', 0x08b, 'mov dword ptr [rcx + rsi], r12d'),
    ('normaliser', 0x005, 'lea edx, [rcx - 0xc0]'),
    ('normaliser', 0x00b, 'cmp edx, 0x20'),
    ('normaliser', 0x019, 'cmp ecx, 0x90'),
    ('normaliser', 0x01f, 'je {+0x43}'),
    ('normaliser', 0x043, 'and sil, 0xf'),
    ('normaliser', 0x047, 'or sil, 0x90'),
    # map entry: pair marker, then key, value and end stages
    ('entry', 0x00d, 'mov r14, rdx'),
    ('entry', 0x010, 'mov rdx, rsi'),
    ('entry', 0x016, 'movabs r12, 0x8000000000000004'),
    ('entry', 0x020, 'cmp byte ptr [rcx + 0x1c], 2'),
    ('entry', 0x024, 'jne {+0x2a}'),
    ('entry', 0x03b, 'mov byte ptr [rax + rsi], 0x92'),
    ('entry', 0x046, 'lea rax, [r12 - 4]'),
    ('entry', 0x062, 'mov qword ptr [rsp + 0x30], rcx'),
    ('entry', 0x077, 'call {key_stage}'),
    ('entry', 0x08a, 'mov rdx, r14'),
    ('entry', 0x08d, 'call {value_stage}'),
    ('entry', 0x0a0, 'call {end_stage}'),
    # key and value stages: a streaming state writes uint(*(u64 *)item)
    ('key_stage', 0x00e, 'mov r15, rsi'),
    ('key_stage', 0x014, 'movabs r12, 0x8000000000000000'),
    ('key_stage', 0x01e, 'mov r13, qword ptr [rsi]'),
    ('key_stage', 0x024, 'neg rax'),
    ('key_stage', 0x027, 'jno {+0x32}'),
    ('key_stage', 0x029, 'mov r14, qword ptr [r15 + 0x18]'),
    ('key_stage', 0x02d, 'jmp {+0xcf}'),
    ('key_stage', 0x0cf, 'mov rdx, qword ptr [rdx]'),
    ('key_stage', 0x0d5, 'mov rsi, r14'),
    ('key_stage', 0x0d8, 'call {uint}'),
    ('key_stage', 0x0e1, 'cmp rax, 2'),
    ('key_stage', 0x0e7, 'add r12, 4'),
    ('value_stage', 0x00e, 'mov r15, rsi'),
    ('value_stage', 0x014, 'movabs r12, 0x8000000000000000'),
    ('value_stage', 0x01e, 'mov r13, qword ptr [rsi]'),
    ('value_stage', 0x024, 'neg rax'),
    ('value_stage', 0x027, 'jno {+0x32}'),
    ('value_stage', 0x029, 'mov r14, qword ptr [r15 + 0x18]'),
    ('value_stage', 0x02d, 'jmp {+0xcf}'),
    ('value_stage', 0x0cf, 'mov rdx, qword ptr [rdx]'),
    ('value_stage', 0x0d5, 'mov rsi, r14'),
    ('value_stage', 0x0d8, 'call {uint}'),
    ('value_stage', 0x0e1, 'cmp rax, 2'),
    ('value_stage', 0x0e7, 'add r12, 4'),
    # end stage: a streaming state returns OK without writing
    ('end_stage', 0x011, 'movabs r14, 0x8000000000000000'),
    ('end_stage', 0x01b, 'mov rcx, qword ptr [rsi]'),
    ('end_stage', 0x021, 'neg rax'),
    ('end_stage', 0x024, 'jo {+0xc2}'),
    ('end_stage', 0x0c2, 'add r14, 4'),
    ('end_stage', 0x0c6, 'mov qword ptr [rbx], r14'),
    # unsigned integer writer width table
    ('uint', 0x008, 'cmp rdx, 0x100'),
    ('uint', 0x00f, 'jae {+0x3f}'),
    ('uint', 0x011, 'test dl, dl'),
    ('uint', 0x013, 'js {+0xf0}'),
    ('uint', 0x02a, 'mov byte ptr [rcx + r9], dl'),
    ('uint', 0x03f, 'cmp rdx, 0x10000'),
    ('uint', 0x046, 'jae {+0x97}'),
    ('uint', 0x05c, 'mov byte ptr [rdi + r9], 0xcd'),
    ('uint', 0x068, 'rol dx, 8'),
    ('uint', 0x097, 'mov rcx, rdx'),
    ('uint', 0x09a, 'shr rcx, 0x20'),
    ('uint', 0x09e, 'jne {+0x136}'),
    ('uint', 0x0b8, 'mov byte ptr [rdi + r9], 0xce'),
    ('uint', 0x0c4, 'bswap edx'),
    ('uint', 0x104, 'mov byte ptr [rcx + r9], 0xcc'),
    ('uint', 0x14a, 'mov byte ptr [rdi + r9], 0xcf'),
    ('uint', 0x156, 'bswap rdx'),
]

# Facts whose offsets differ between copies: role -> list of (copy1, copy2, copy3) addresses and text.
ABS_FACTS = [
    ('schema', (0x2bc17ce, 0x449ef9e, 0x549c58e), 'mov r15, rdx'),
    ('schema', (0x2bc17d1, 0x449efa1, 0x549c591), 'mov r14, rsi'),
    ('schema', (0x2bc1a3b, 0x449f20b, 0x549c7fc), 'lea rdx, [r14 + 0x30]'),
    ('schema', (0x2bc1a42, 0x449f212, 0x549c803), 'mov rsi, r15'),
    ('schema', (0x2bc1a45, 0x449f215, 0x549c806), 'call {oi_field}'),
    ('map_loop', (0x2202234, 0x4151994, 0x52c5a84), 'mov r15, rsi'),
    ('map_loop', (0x220223a, 0x415199a, 0x52c5a8a), ('cmp qword ptr [rdx], 2', 'cmp dword ptr [rdx], 2',
                                                     'cmp qword ptr [rdx], 2')),
    ('map_loop', (0x220224c, 0x41519ab, 0x52c5a9c), 'shr rcx, 4'),
    ('map_loop', (0x2202254, 0x41519b3, 0x52c5aa4), 'shr rdx, 4'),
    ('map_loop', (0x220225d, 0x41519bc, 0x52c5aad), 'mov rdx, qword ptr [rax + 0x40]'),
    ('map_loop', (0x220226e, 0x41519cd, 0x52c5abe), 'shr rcx, 0x20'),
    ('map_loop', (0x22022b4, 0x4151a13, 0x52c5b04), 'mov rsi, r15'),
    ('map_loop', (0x22022b7, 0x4151a16, 0x52c5b07), 'call {array_header}'),
    ('map_loop', (0x220233e, 0x4151a9d, 0x52c5b8e), 'mov qword ptr [rsp + 0x38], r15'),
    ('map_loop', (0x2202380, 0x4151ad0, 0x52c5bd0), 'mov rcx, qword ptr [rsp + 0x38]'),
    ('map_loop', (0x2202388, 0x4151ad8, 0x52c5bd8), 'mov rsi, rax'),
    ('map_loop', (0x220238b, 0x4151adb, 0x52c5bdb), 'call {entry}'),
    ('map_loop', (0x22023f5, 0x4151b45, 0x52c5c45), 'lea rdx, [rax + 8]'),
]

# Exact direct-call target sets of each map loop (GOT-slot allocator calls excluded).
MAP_LOOP_CALLS = (
    {0x25e7c10, 0x22877f0, 0x2388170, 0x227e1b0, UNWIND_RESUME},
    {0x3d50540, 0x41bf660, 0x37c3750, 0x41acd70, UNWIND_RESUME},
    {0x57cee80, 0x5315e20, 0x51347f0, 0x5306d60, UNWIND_RESUME},
)

MD = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(body, start):
    rows = {}
    for ins in MD.disasm(body, start):
        rows[ins.address] = (ins.size, f'{ins.mnemonic} {ins.op_str}'.strip())
    return rows


def expand(text, copy, start):
    names = {role: hex(BODIES[role][copy][0]) for role in BODIES}
    out = text
    while '{' in out:
        i, j = out.index('{'), out.index('}')
        key = out[i + 1:j]
        val = hex(start + int(key[1:], 16)) if key.startswith('+') else names[key]
        out = out[:i] + val + out[j + 1:]
    return out


def fact_list():
    facts = []
    for role, rel, text in REL_FACTS:
        for copy in range(3):
            start = BODIES[role][copy][0]
            facts.append((role, copy, start + rel, expand(text, copy, start)))
    for role, addrs, text in ABS_FACTS:
        for copy in range(3):
            t = text[copy] if isinstance(text, tuple) else text
            facts.append((role, copy, addrs[copy], expand(t, copy, BODIES[role][copy][0])))
    return facts


def check_facts(bodies, facts):
    """bodies: (role, copy) -> decoded rows. Returns failing fact descriptions."""
    bad = []
    for role, copy, addr, text in facts:
        row = bodies[(role, copy)].get(addr)
        if row is None or row[1] != text:
            bad.append(f'{role}#{copy + 1} {addr:#x}: want {text!r}, got {row and row[1]!r}')
    return bad


def call_targets(rows):
    out = set()
    for _addr, (_size, text) in rows.items():
        if text.startswith('call 0x'):
            out.add(int(text[5:], 16))
    return out


def check_calls(bodies):
    bad = []
    for copy in range(3):
        got = call_targets(bodies[('map_loop', copy)])
        if got != MAP_LOOP_CALLS[copy]:
            bad.append(f'map_loop#{copy + 1} direct calls {sorted(map(hex, got))}')
        if got & set(MAP_HEADERS):
            bad.append(f'map_loop#{copy + 1} calls a map-header writer')
    return bad


def body_bytes(data, start, end):
    return data[start - TEXT_DELTA:end - TEXT_DELTA]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--target', default=str(ROOT / 'artifacts/node/115/hl-node'))
    args = ap.parse_args()
    data = Path(args.target).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARGET_SHA256:
        sys.exit(f'refusing input with SHA-256 {digest}')
    _, fdes, _ = fde_extents(data)
    by_start = {}
    for f in fdes:
        by_start.setdefault(f['start'], set()).add(f['end'])
    failures, raw, decoded, ninstr = [], {}, {}, 0
    for role, copies in BODIES.items():
        for copy, (start, end) in enumerate(copies):
            if by_start.get(start) != {end}:
                failures.append(f'{role}#{copy + 1} FDE {start:#x}: ends {by_start.get(start)} != {end:#x}')
            raw[(role, copy)] = body_bytes(data, start, end)
            if hashlib.sha256(raw[(role, copy)]).hexdigest() != BODY_SHA256[start]:
                failures.append(f'{role}#{copy + 1} {start:#x}: body SHA-256 differs')
            rows = decode(raw[(role, copy)], start)
            if sum(s for s, _ in rows.values()) != end - start:
                failures.append(f'{role}#{copy + 1} decode does not reach the FDE end')
            decoded[(role, copy)] = rows
            ninstr += len(rows)
            print(f'{role:13s} copy {copy + 1} {start:#x}..{end:#x} {end - start:4d} B '
                  f'{len(rows):3d} insns sha256 {hashlib.sha256(raw[(role, copy)]).hexdigest()}')
    facts = fact_list()
    failures += check_facts(decoded, facts)
    failures += check_calls(decoded)
    print(f'bodies {len(raw)}, instructions {ninstr}, facts {len(facts)}, map-loop call sets 3')

    # Corruption controls: flip one byte of each fact's instruction (its last
    # byte, which holds the immediate, displacement or rel32) and require the
    # fact check to fail; then redirect each map loop's header call to the
    # corresponding map-header writer and require the call-set check to fail.
    caught = 0
    for fact in facts:
        role, copy, addr, _text = fact
        start = BODIES[role][copy][0]
        size = decoded[(role, copy)][addr][0]
        body = bytearray(raw[(role, copy)])
        body[addr - start + size - 1] ^= 0x01
        rows = dict(decoded)
        rows[(role, copy)] = decode(bytes(body), start)
        caught += bool(check_facts(rows, [fact]))
    header_calls = (0x22022b7, 0x4151a16, 0x52c5b07)
    for copy in range(3):
        start = BODIES['map_loop'][copy][0]
        site = header_calls[copy]
        body = bytearray(raw[('map_loop', copy)])
        rel = MAP_HEADERS[copy] - (site + 5)
        body[site - start + 1:site - start + 5] = rel.to_bytes(4, 'little', signed=True)
        rows = dict(decoded)
        rows[('map_loop', copy)] = decode(bytes(body), start)
        caught += bool(check_calls(rows))
    controls = len(facts) + 3
    print(f'corruption controls caught {caught}/{controls}')
    if caught != controls:
        failures.append('a corruption control was not detected')
    if failures:
        print('\n'.join(failures))
        sys.exit(1)
    print('OK: #115 asset_to_oi_cap is an array of [uint key, uint value] pairs')


if __name__ == '__main__':
    main()
