#!/usr/bin/env python3
"""RE-007 #3920: re-derive the node #115 encodings of the four Main state fields.

Static only. The script reads the pinned ELF bytes, takes function extents
from `.eh_frame` through tools/fde_extents.py and decodes the listed bodies
with Capstone. It never executes or emulates the captured node.

Claims checked in all three copies of the Main arm of the Main/Hip3 envelope
(0x2bc2700, 0x44f6f40, 0x549d760; value = the Main payload):
  value+0x08 asset_to_recent_oi: field helper -> pair loop whose code equals the
      asset_to_oi_cap loop except for its entry writer -> entry: 0x92 (unless
      writer[+0x1c] == 2), key stage (uint of the key qword), then the value
      qword through the signed writer.
  value+0x28 override_max_oi_per_second: field helper -> the asset_to_oi_cap
      loop itself ([uint, uint] pairs).
  Both helpers walk the same container: a 16-byte-element ring buffer, or a
      B-tree form when its first word is 0x8000000000000000.
  value+0x48 reset_recent_oi_bucket_guard: header ((flag ^ 1) << 4) | 0x82,
      `last_bucket` = uint(guard+8), then `bucket_millis` = uint(guard+0); keys
      only when writer[+0x1b] == 1.
  value+0x58 assets_at_open_interest_cap: B-tree {root, height, length}; array
      header with the length (0 without a root), then uint of each 8-byte key
      (key slot node+8+8*idx, len u16 at node+0x62).
  signed writer: rmp write_sint widths: -32..-1 one byte; 0xd0, 0xd1, 0xd2, 0xd3
      below that; from 0 up 1 byte below 0x80, else 0xcc/0xcd/0xce/0xcf helpers.
Roles shared with RE-007-node115-hip3-oi-cap-pairs (array header, key and end
stages, uint writer, the asset_to_oi_cap entry) are re-derived by that
packet's verify.py; replay.sh runs both.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402

TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_DELTA = 0x1000  # .text VA 0x1419300 is file offset 0x1418300

# role -> ((start, FDE end, body SHA-256) for copy 1, 2, 3)
BODIES = {
    'main': (
        (0x2bc2700, 0x2bc2e34, '7a049e990a46bf6a229c7c5e77dc5cb10b3d978e4a961eb7e64f9c1f4618e2f7'),
        (0x44f6f40, 0x44f76ba, '796f1db32044c17b1e7abc7d847600a274e4b4367b29d5efa21065063fe65d09'),
        (0x549d760, 0x549de94, '4158805f6049742acc2851e7ccca58b116241ccb54f1daedad83bdda4e7fccd8')),
    'recent_field': (
        (0x21f4f80, 0x21f5093, '042cacd92336ce3b8ddbb91db84f186fe21a49aee91a41e0244a296da2d52ec4'),
        (0x4125e20, 0x4125f33, 'abdf652c3302b5ca9246f514eccf9cfe2710a2f959277570d523359f7ecfb767'),
        (0x526fb90, 0x526fca3, 'be50ba4516204d435883f6dc0780f6c510fd560e1abfc8ba8e20dc5873cfa1fc')),
    'override_field': (
        (0x21f3d10, 0x21f3e23, '2b9c79e76d49c8603e9b21aa1620c0825b0b7cecc24f66731fbab08067d2fb47'),
        (0x4126a10, 0x4126b23, '6cd10b8acff2ccb4c7687c55feb6bc42d0b73b7ada45f71609274b9a5c6939fb'),
        (0x5270c20, 0x5270d33, '45e85c68a8574d73a8d1d2c348c975a5523cf38e983c3408869c76f1e391a69c')),
    'recent_loop': (
        (0x2251960, 0x2251c8f, '0a590b8d9ed0fdf8c1af79364813d383f238199b70f6b1861e058d4914ec548b'),
        (0x4154e10, 0x415512f, 'b461dc123399cd28273b41c85ea3702bdd9201b96629cbd53d1a81ff6135b9ce'),
        (0x52cbfb0, 0x52cc2df, 'a9d7308a0892acd0619d1696e4e11afd0fc22064e53341aa5d8282dadab14b87')),
    'oi_loop': (  # asset_to_oi_cap loop, pinned by RE-007-node115-hip3-oi-cap-pairs
        (0x2202220, 0x220254f, '193f5c9204ae79688f2e9f3e071b9040ecdedfa1459dd0abe15ba827aacd49fd'),
        (0x4151980, 0x4151c9f, 'a51bd19816b9879a55113cea106905f7d9194a6e3e2dfe4ae63d2ac0105152a0'),
        (0x52c5a70, 0x52c5d9f, 'fae45e1bd56294d5f1aef079b3ec70dfa2de1f68af3beb44a8a29e56afcb5867')),
    'recent_entry': (
        (0x22896e0, 0x22898f8, 'b438145100eda4107ab8e7397bb12343be7d6847a15a924988141d2d66f86cfa'),
        (0x41c02e0, 0x41c04f8, 'bf737940cbc21659dd4b8e7c2042c2abc24e0c81e108156d59c7a09974cb27a9'),
        (0x5316400, 0x5316618, '0be40ff34638b650c73f5c5e837f4fa7ef88d0fed102fe5604acd6a1dba0a47b')),
    'sint': (
        (0x25e8e80, 0x25e92e7, '77db8a59596c2f0812c019d129612f4164e713f9fc8384fe1ba99b12fce0c789'),
        (0x3d50f20, 0x3d51387, '2f23ac121f9183306970ed82ded7a5b5a53554d20ab1ce1c5fc3c17320d3b8b0'),
        (0x4e38270, 0x4e386cb, 'a3c16a9deb8b9d7054f6013d9c97866ebd1e60ba7b45f101ee71eff04166a51b')),
    'u8': (
        (0x25ea2a0, 0x25ea32c, 'e4e79d76f58e593d80af47ecd3f83b5e04780ac9e9fef311626f637aa0ab112a'),
        (0x3d51be0, 0x3d51c6c, '907228530efcd8a8180ef0be489d7e538094f9dfb6e4affc37d214628e026325'),
        (0x57d03d0, 0x57d0461, '20685cad5fb1d2a9a5fd31df43f8a0e9a7d63e5763afc4fd2826ee1bb8089297')),
    'u16': (
        (0x25ea640, 0x25ea6d5, '0a824f9d363d5040fef26cde483360daa65fc2c69741a040810bb8bd051a55c6'),
        (0x3d51c70, 0x3d51d05, 'bbff0a6380876906e4081c2a731e294c36f065a7fa19d81901cb1b97a24d50b7'),
        (0x57d0470, 0x57d050a, '6dbc7c406476607788a46780b7748592af4b81dd2e4fec494006b4c7e728b39f')),
    'u32': (
        (0x25ea6e0, 0x25ea772, '4b3814f44961bb95ccab84a2153a8c86b95b042276696e593f38df8011786a57'),
        (0x3d51ea0, 0x3d51f32, '305e61c27f86d5ceb6d4e8ef42d71cdd9d9db9a3294aa4e861a7cc919b1cd4b2'),
        (0x57d06b0, 0x57d0747, '67701742474ae4455043749f9c84aa550f50937e3a2adbfb6e5d460e17a519fb')),
    'u64': (
        (0x25eaab0, 0x25eab4a, '9cc2168b0eb346431ed4e2433b53d2d640e4ac260e97e448d2a360c197afb36f'),
        (0x3d52270, 0x3d5230a, 'bd9d86ecb26f75f35f0e4b479c0409e07fab194eb2058c9cbb38da0834b39842'),
        (0x57d0a80, 0x57d0b1f, '418b118d7bcf315a4c213d33d466b6bb554065e8dd7038c7d012e314a2d8468a')),
    'guard': (
        (0x2c7dea0, 0x2c7e0a9, '7a8b5ccb114ef7ed3834544980b9d06b6226f466d6d77776eabe268b04420c48'),
        (0x4229cc0, 0x4229ec9, 'f47a304068c9a4aef895e4e769e7a87f86d106a0831ab46e6718e42662c2a008'),
        (0x5616e10, 0x5617019, '689fd8b854581e24f67c4ead136b80f2b4197dc981d44b1b153ebd634274fb78')),
    'cap_set': (
        (0x2246990, 0x2246bdd, '727842d4cce3c6a9dabd66f30613c25647b3a765a83768ca014426fd3073b584'),
        (0x4177e10, 0x417805d, '9d36825ab2baa431e4f7e62ea5caf8ec05906c9da405fbefdcdf9a8959942592'),
        (0x52b7b50, 0x52b7d9d, '03112e2add0e5178a8f28a0fbb90b4c2e0c79ff61760de507c9268dc5b04516a')),
    'set_next': (
        (0x2386c70, 0x2386e47, '5139fde41e5a2fdbf07d8ebdee3aaa265a933915e8e4aa459eea6eca0377c6c8'),
        (0x37c4aa0, 0x37c4c77, '9d65292540df2dbb9bd3a64071152bcc6f96d83651128ad6aaa82b3815660ea1'),
        (0x51343f0, 0x51345c7, '424617a51054ea0b595345478d5c68b0f893a2446d73dc73cb4245ec8f5ac5b0')),
}
# Callees named in facts but not body-pinned here (copy 1, 2, 3).
CALLEES = {
    'str': (0x25e8bf0, 0x41c6610, 0x57cf5d0),
    'array_header': (0x25e7c10, 0x3d50540, 0x57cee80),
    'uint': (0x25e9f10, 0x3d51450, 0x57cfd20),
    'key_stage': (0x2296160, 0x41cfc10, 0x53206b0),
    'end_stage': (0x22999e0, 0x41d4150, 0x5325140),
    'oi_entry': (0x22877f0, 0x41bf660, 0x5315e20),
    'map_next': (0x2388170, 0x37c3750, 0x51347f0),
    'finish': (0x227e1b0, 0x41acd70, 0x5306d60),
    'grow': (0x231e050, 0x43bd910, 0x5963a10),
    'byte1': (0x2317660, 0x3d984d0, 0x57cde80),  # copy 3: write_marker(FixPos)
    'append': (None, None, 0x5b2c010),
}
MAP_HEADERS = (0x25e7540, 0x3d4f9a0, 0x57cdfd0)
UNWIND_RESUME = 0x63f0a50

# Facts at the same offset in every copy. `{role}` is that copy's address of
# the role; `{+0xNN}` is this body's start plus NN.
REL_FACTS = [
    # asset_to_recent_oi field helper: key only when writer[+0x1b] != 0, then the
    # niche test and the 16-byte ring-buffer slices handed to the pair loop
    ('recent_field', 0x011, 'movabs r12, 0x8000000000000000'),
    ('recent_field', 0x01e, 'cmp byte ptr [r14 + 0x1b], 0'),
    ('recent_field', 0x02e, 'call {str}'),
    ('recent_field', 0x039, 'mov rax, qword ptr [r15]'),
    ('recent_field', 0x03c, 'cmp rax, r12'),
    ('recent_field', 0x0ab, 'shl rdx, 4'),
    ('recent_field', 0x0b2, 'shl rax, 4'),
    ('recent_field', 0x0b9, 'shl rcx, 4'),
    ('recent_field', 0x0c0, 'mov r8d, 2'),
    ('recent_field', 0x0ff, 'call {recent_loop}'),
    # override_max_oi_per_second field helper: same walk, asset_to_oi_cap loop
    ('override_field', 0x011, 'movabs r12, 0x8000000000000000'),
    ('override_field', 0x01e, 'cmp byte ptr [r14 + 0x1b], 0'),
    ('override_field', 0x02e, 'call {str}'),
    ('override_field', 0x039, 'mov rax, qword ptr [r15]'),
    ('override_field', 0x03c, 'cmp rax, r12'),
    ('override_field', 0x0ab, 'shl rdx, 4'),
    ('override_field', 0x0b2, 'shl rax, 4'),
    ('override_field', 0x0b9, 'shl rcx, 4'),
    ('override_field', 0x0c0, 'mov r8d, 2'),
    ('override_field', 0x0ff, 'call {oi_loop}'),
    # recent-OI entry: pair marker, key stage, then the value qword -> sint
    ('recent_entry', 0x00e, 'mov rbp, rdx'),
    ('recent_entry', 0x011, 'mov rdx, rsi'),
    ('recent_entry', 0x021, 'cmp byte ptr [rcx + 0x1c], 2'),
    ('recent_entry', 0x03c, 'mov byte ptr [rax + rsi], 0x92'),
    ('recent_entry', 0x076, 'call {key_stage}'),
    ('recent_entry', 0x093, 'cmp r15, r13'),
    ('recent_entry', 0x096, 'je {+0x11e}'),
    ('recent_entry', 0x11e, 'mov rdx, qword ptr [rbp]'),
    ('recent_entry', 0x125, 'mov rsi, r12'),
    ('recent_entry', 0x128, 'call {sint}'),
    ('recent_entry', 0x13f, 'call {end_stage}'),
    # signed writer, negative ranges
    ('sint', 0x00c, 'cmp rdx, -0x21'),
    ('sint', 0x023, 'mov byte ptr [rcx + r9], dl'),
    ('sint', 0x041, 'cmp rdx, -0x81'),
    ('sint', 0x05e, 'mov byte ptr [rcx + r9], 0xd0'),
    ('sint', 0x073, 'mov byte ptr [rcx + r9], dl'),
    ('sint', 0x08e, 'cmp rdx, -0x8001'),
    ('sint', 0x0ab, 'mov byte ptr [rdi + r9], 0xd1'),
    ('sint', 0x0b7, 'rol dx, 8'),
    ('sint', 0x0e5, 'movabs rcx, 0xffffffff7fffffff'),
    ('sint', 0x0ef, 'cmp rdx, rcx'),
    ('sint', 0x108, 'mov byte ptr [rdi + r9], 0xd2'),
    ('sint', 0x114, 'bswap edx'),
    ('sint', 0x13f, 'cmp rdx, -0x80000000'),
    ('sint', 0x168, 'bswap rdx'),
    # unsigned width helpers used by its non-negative branch
    ('u8', 0x013, 'mov byte ptr [rcx + rax], 0xcc'),
    ('u16', 0x013, 'mov byte ptr [rdx + rax], 0xcd'),
    ('u16', 0x027, 'rol si, 8'),
    ('u32', 0x013, 'mov byte ptr [rdx + rax], 0xce'),
    ('u32', 0x027, 'bswap esi'),
    ('u64', 0x014, 'mov byte ptr [rdx + rax], 0xcf'),
    ('u64', 0x028, 'bswap rsi'),
    # reset_recent_oi_bucket_guard
    ('guard', 0x00c, 'mov r14, rdx'),
    ('guard', 0x00f, 'mov r15, rsi'),
    ('guard', 0x015, 'movzx ebp, byte ptr [rdx + 0x1b]'),
    ('guard', 0x01d, 'xor bpl, 1'),
    ('guard', 0x021, 'shl bpl, 4'),
    ('guard', 0x025, 'or bpl, 0x82'),
    ('guard', 0x036, 'mov byte ptr [rax + rsi], bpl'),
    ('guard', 0x041, 'mov rdx, qword ptr [r15 + 8]'),
    ('guard', 0x045, 'cmp byte ptr [r14 + 0x1b], 1'),
    ('guard', 0x058, 'mov byte ptr [rax + rsi], 0xab'),
    ('guard', 0x070, 'movabs rcx, 0x6375625f7473616c'),
    ('guard', 0x07e, 'mov dword ptr [rax + rsi + 7], 0x74656b63'),
    ('guard', 0x09e, 'call {uint}'),
    ('guard', 0x0ad, 'cmp byte ptr [r14 + 0x1b], 1'),
    ('guard', 0x0c8, 'mov byte ptr [rax + rsi], 0xad'),
    ('guard', 0x0e0, 'movabs rcx, 0x73696c6c696d5f74'),
    ('guard', 0x0ea, 'mov qword ptr [rax + rsi + 5], rcx'),
    ('guard', 0x0ef, 'movabs rcx, 0x6d5f74656b637562'),
    ('guard', 0x105, 'mov rdx, qword ptr [r15]'),
    ('guard', 0x10e, 'call {uint}'),
    # assets_at_open_interest_cap
    ('cap_set', 0x019, 'mov rcx, qword ptr [rdx]'),
    ('cap_set', 0x01c, 'mov rsi, qword ptr [rdx + 8]'),
    ('cap_set', 0x025, 'test rcx, rcx'),
    ('cap_set', 0x02e, 'mov rdx, qword ptr [rax + 0x10]'),
    ('cap_set', 0x03f, 'shr rax, 0x20'),
    ('cap_set', 0x094, 'call {array_header}'),
    ('cap_set', 0x133, 'call {set_next}'),
    ('cap_set', 0x13d, 'cmp qword ptr [rsp], r13'),
    ('cap_set', 0x148, 'mov rdx, qword ptr [rax]'),
    ('cap_set', 0x14e, 'call {uint}'),
    ('cap_set', 0x1b3, 'call {finish}'),
    # B-tree set iterator step: remaining count, u16 len/parent_idx, key slots
    ('set_next', 0x001, 'mov rax, qword ptr [rdi + 0x40]'),
    ('set_next', 0x02b, 'movzx edx, word ptr [rcx + 0x62]'),
    ('set_next', 0x0ef, 'movzx eax, word ptr [rcx + 0x60]'),
    ('set_next', 0x101, 'lea rcx, [rdx + rax*8]'),
    ('set_next', 0x105, 'add rcx, 0x70'),
    ('set_next', 0x189, 'lea rax, [rdx + rax*8]'),
    ('set_next', 0x18d, 'add rax, 8'),
]

# Facts whose offsets (or text) differ between copies: (role, (off1, off2, off3), text).
OFF_FACTS = [
    ('main', (0x0ad, 0x0f0, 0x0ad), 'lea r8, [r14 + 8]'),
    ('main', (0x0c7, 0x108, 0x0c7), 'mov ecx, 0x12'),
    ('main', (0x0cc, 0x10d, 0x0cc), 'call {recent_field}'),
    ('main', (0x0dc, 0x11c, 0x0dc), 'lea r8, [r14 + 0x28]'),
    ('main', (0x0f1, 0x12f, 0x0f1), 'mov ecx, 0x1a'),
    ('main', (0x0f6, 0x134, 0x0f6), 'call {override_field}'),
    ('main', (0x106, 0x143, 0x106), 'lea rsi, [r14 + 0x48]'),
    ('main', (0x10a, 0x147, 0x10a), 'cmp byte ptr [r15 + 0x1b], 1'),
    ('main', (0x125, 0x162, 0x125), 'mov byte ptr [rcx + rax], 0xbc'),
    ('main', (0x161, 0x19c, 0x161), 'mov rdx, r15'),
    ('main', (0x164, 0x19f, 0x164), 'call {guard}'),
    ('main', (0x174, 0x1ae, 0x174), 'cmp byte ptr [r15 + 0x1b], 1'),
    ('main', (0x182, 0x1bc, 0x182), 'mov edx, 0x1b'),
    ('main', (0x199, 0x1d3, 0x199), 'add r14, 0x58'),
    ('main', (0x1a5, 0x1dd, 0x1a5), 'mov rdx, r14'),
    ('main', (0x1a8, 0x1e0, 0x1a8), 'call {cap_set}'),
    ('sint', (0x146, 0x146, 0x146), ('jge {+0x194}', 'jge {+0x194}', 'jge {+0x198}')),
    ('sint', (0x15c, 0x15c, 0x15c), ('mov byte ptr [rdi + r9], 0xd3', 'mov byte ptr [rdi + r9], 0xd3',
                                     'mov byte ptr [rax + r9], 0xd3')),
    ('sint', (0x178, 0x178, 0x175), ('mov qword ptr [rdi + r9], rdx', 'mov qword ptr [rdi + r9], rdx',
                                     'mov edx, 8')),
    ('sint', (0x194, 0x194, 0x19b), 'cmp rdx, 0x80'),
    ('sint', (0x19d, 0x19d, 0x1a7), ('mov byte ptr [rsp + 0xf], dl', 'mov byte ptr [rsp + 0xf], dl',
                                     'xor esi, esi')),
    ('sint', (0x1b7, 0x1b7, 0x1ac), 'call {byte1}'),
    ('sint', (0x1d3, 0x1d3, 0x1cc), 'cmp rdx, 0x100'),
    ('sint', (0x1e4, 0x1e4, 0x1da), 'call {u8}'),
    ('sint', (0x1f9, 0x1f9, 0x1fb), 'cmp rdx, 0x10000'),
    ('sint', (0x20a, 0x20a, 0x209), 'call {u16}'),
    ('sint', (0x228, 0x228, 0x23d), 'shr rax, 0x20'),
    ('sint', (0x230, 0x230, 0x245), 'call {u32}'),
    ('sint', (0x248, 0x248, 0x25f), 'call {u64}'),
]
# Copy 3 hands the 0xd3 payload to an append callee instead of storing it inline.
COPY3_FACTS = [
    ('sint', 0x4e383f0, 'call {append}'),
]

# Exact direct-call target sets (GOT-slot calls excluded).
CALL_SETS = {
    'recent_loop': ('array_header', 'recent_entry', 'map_next', 'finish', 'unwind'),
    'cap_set': ('array_header', 'set_next', 'uint', 'finish', 'unwind'),
    'guard': ('uint', 'grow'),
    'recent_entry': ('key_stage', 'array_header', 'uint', 'sint', 'end_stage', 'grow', 'unwind'),
    'recent_field': ('str', 'recent_loop'),
    'override_field': ('str', 'oi_loop'),
}

MD = Cs(CS_ARCH_X86, CS_MODE_64)


def addr_of(name, copy):
    if name == 'unwind':
        return UNWIND_RESUME
    if name in BODIES:
        return BODIES[name][copy][0]
    return CALLEES[name][copy]


def decode(body, start):
    rows = {}
    for ins in MD.disasm(body, start):
        rows[ins.address] = (ins.size, f'{ins.mnemonic} {ins.op_str}'.strip())
    return rows


def expand(text, copy, start):
    out = text
    while '{' in out:
        i, j = out.index('{'), out.index('}')
        key = out[i + 1:j]
        val = hex(start + int(key[1:], 16)) if key.startswith('+') else hex(addr_of(key, copy))
        out = out[:i] + val + out[j + 1:]
    return out


def fact_list():
    facts = []
    for role, rel, text in REL_FACTS:
        for copy in range(3):
            start = BODIES[role][copy][0]
            facts.append((role, copy, start + rel, expand(text, copy, start)))
    for role, offs, text in OFF_FACTS:
        for copy in range(3):
            start = BODIES[role][copy][0]
            t = text[copy] if isinstance(text, tuple) else text
            facts.append((role, copy, start + offs[copy], expand(t, copy, start)))
    for role, addr, text in COPY3_FACTS:
        facts.append((role, 2, addr, expand(text, 2, BODIES[role][2][0])))
    return facts


def check_facts(bodies, facts):
    bad = []
    for role, copy, addr, text in facts:
        row = bodies[(role, copy)].get(addr)
        if row is None or row[1] != text:
            bad.append(f'{role}#{copy + 1} {addr:#x}: want {text!r}, got {row and row[1]!r}')
    return bad


def call_targets(rows):
    return {int(t[5:], 16) for _a, (_s, t) in rows.items() if t.startswith('call 0x')}


def check_calls(bodies):
    bad = []
    for role, names in CALL_SETS.items():
        for copy in range(3):
            got = call_targets(bodies[(role, copy)])
            want = {addr_of(n, copy) for n in names}
            if got != want:
                bad.append(f'{role}#{copy + 1} direct calls {sorted(map(hex, got))}')
            if got & set(MAP_HEADERS):
                bad.append(f'{role}#{copy + 1} calls a map-header writer')
    return bad


def normalised(rows, start, end, entry):
    """Instruction text with body-internal targets made relative, the entry
    writer named, and RIP-relative operands made absolute."""
    out = []
    for addr in sorted(rows):
        size, text = rows[addr]
        text = re.sub(r'rip ([+-]) (0x[0-9a-f]+)',
                      lambda m: f'abs {addr + size + (1 if m.group(1) == "+" else -1) * int(m.group(2), 16):#x}',
                      text)

        def name(m):
            v = int(m.group(0), 16)
            if v == entry:
                return 'ENTRY'
            if start <= v < end:
                return f'+{v - start:#x}'
            return m.group(0)
        out.append((addr - start, re.sub(r'0x[0-9a-f]{6,}', name, text)))
    return out


def check_same_loop(bodies):
    """The recent-OI loop must be the asset_to_oi_cap loop with only its entry
    writer replaced."""
    bad = []
    for copy in range(3):
        r0, r1, _ = BODIES['recent_loop'][copy]
        o0, o1, _ = BODIES['oi_loop'][copy]
        a = normalised(bodies[('recent_loop', copy)], r0, r1, BODIES['recent_entry'][copy][0])
        b = normalised(bodies[('oi_loop', copy)], o0, o1, CALLEES['oi_entry'][copy])
        if a != b:
            diff = next(((x, y) for x, y in zip(a, b) if x != y), (len(a), len(b)))
            bad.append(f'recent_loop#{copy + 1} differs from the asset_to_oi_cap loop: {diff}')
    return bad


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
        for copy, (start, end, sha) in enumerate(copies):
            if by_start.get(start) != {end}:
                failures.append(f'{role}#{copy + 1} FDE {start:#x}: ends {by_start.get(start)} != {end:#x}')
            raw[(role, copy)] = data[start - TEXT_DELTA:end - TEXT_DELTA]
            got = hashlib.sha256(raw[(role, copy)]).hexdigest()
            if got != sha:
                failures.append(f'{role}#{copy + 1} {start:#x}: body SHA-256 differs')
            rows = decode(raw[(role, copy)], start)
            if sum(s for s, _ in rows.values()) != end - start:
                failures.append(f'{role}#{copy + 1} decode does not reach the FDE end')
            decoded[(role, copy)] = rows
            ninstr += len(rows)
            print(f'{role:14s} copy {copy + 1} {start:#x}..{end:#x} {end - start:4d} B '
                  f'{len(rows):3d} insns sha256 {got}')
    facts = fact_list()
    failures += check_facts(decoded, facts)
    failures += check_calls(decoded)
    failures += check_same_loop(decoded)
    print(f'bodies {len(raw)}, instructions {ninstr}, facts {len(facts)}, '
          f'call sets {len(CALL_SETS) * 3}, loop equalities 3')

    # Corruption controls: flip the last byte of each fact's instruction and
    # require the fact check to fail; redirect the array-header call of the
    # recent-OI loop and of the set writer to the copy's map-header writer and
    # require the call-set check to fail; change the recent-OI loop's ring
    # stride and require the loop equality to fail.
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
    redirects = 0
    for role in ('recent_loop', 'cap_set'):
        for copy in range(3):
            start = BODIES[role][copy][0]
            hdr = CALLEES['array_header'][copy]
            site = next(a for a, (_s, t) in decoded[(role, copy)].items() if t == f'call {hdr:#x}')
            body = bytearray(raw[(role, copy)])
            rel = MAP_HEADERS[copy] - (site + 5)
            body[site - start + 1:site - start + 5] = rel.to_bytes(4, 'little', signed=True)
            rows = dict(decoded)
            rows[(role, copy)] = decode(bytes(body), start)
            caught += bool(check_calls(rows))
            redirects += 1
    for copy in range(3):
        start = BODIES['recent_loop'][copy][0]
        site = next(a for a, (_s, t) in sorted(decoded[('recent_loop', copy)].items()) if t == 'shr rcx, 4')
        body = bytearray(raw[('recent_loop', copy)])
        body[site - start + decoded[('recent_loop', copy)][site][0] - 1] ^= 0x01
        rows = dict(decoded)
        rows[('recent_loop', copy)] = decode(bytes(body), start)
        caught += bool(check_same_loop(rows))
    controls = len(facts) + redirects + 3
    print(f'corruption controls caught {caught}/{controls}')
    if caught != controls:
        failures.append('a corruption control was not detected')
    if failures:
        print('\n'.join(failures))
        sys.exit(1)
    print('OK: #115 Main fields: asset_to_recent_oi [[uint, sint]], override_max_oi_per_second '
          '[[uint, uint]], reset_recent_oi_bucket_guard [last_bucket, bucket_millis], '
          'assets_at_open_interest_cap [uint] ascending')


if __name__ == '__main__':
    main()
