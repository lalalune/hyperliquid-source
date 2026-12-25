"""Check ownership-release order on both the normal and unwind paths."""
from elf_records import only
from machine import (SLOT, after, check, code, extent, landing, relative, rip, target, text)
from transition import run


def target_paths(img):
    start = 0x1696780
    f = code(img, start)
    check(extent(img, start) == 231 and text(f[0x1696789]) == 'mov rbx, rdi', 'ArcInner origin')
    check(rip(f[0x1696811]) == SLOT and landing(img, start, f[0x1696811]) == '0x169681c/0',
          'directory force unwind')
    run(f, 0x1696817, 'jmp 0x1696796', 'mov r14, rax')
    for p, join in ((0x1696796, 0x16967ab), (0x169681f, 0x1696834)):
        end = run(f, p, 'mov rsi, qword ptr [rbx + 0x10]', 'test rsi, rsi',
                  f'je {join:#x}', 'mov rdi, qword ptr [rbx + 0x18]', 'xor edx, edx')
        check(relative(img, rip(f[end])) == 0x635de30 and after(f[end]) == join, 'directory buffer release')
    run(f, 0x16967ab, 'lea r15, [rbx + 0x28]', 'mov rdi, r15')
    run(f, 0x1696834, 'add rbx, 0x28', 'mov rdi, rbx', 'call 0x1696730', 'jmp 0x169685f')
    other = code(img, 0x1696730)
    check(relative(img, rip(f[0x16967b2])) == relative(img, rip(other[0x1696737])) == 0x1570bf0,
          'both routes release the registration')
    check(landing(img, start, f[0x169683b]) == '0x1696842/1' and relative(img, rip(f[0x1696842])) == 0x1680cab,
          'directory nested cleanup panic')
    run(f, 0x169685f, 'mov rdi, r14', 'call 0x63f0a50')


def linked(img, names, mode):
    force, size = only(v for k, v in names.items() if 'OwnedDbDir21initialize_build_mode17h' in k)
    check(size == 79, 'real force function')
    base_role = 'node115_base' if mode == 'integrated' else 'node115_db'
    base = only(a for n, (a, z) in names.items() if base_role in n and
                ('BUILD_MODE' in n or 'ARGUMENTS' in n) and z == 32)
    gate = code(img, force)
    check([rip(i) - base for i in gate.values() if rip(i) and base <= rip(i) < base + 32] == [24, 0, 24],
          'which cell does the real owner force?')
    checks = {}
    for who in ('force_owned', 'release_directory', 'scan'):
        entry, n = names[who]
        fn = code(img, entry, n)
        hits = [p - entry for p, i in fn.items() if i.mnemonic in ('call', 'jmp')
                and img.dynamic.get(rip(i)) == (8, force, '')]
        checks[who] = hits
        if who == 'release_directory':
            check(hits == [0x30] and landing(img, entry, fn[entry + 0x30]) == f'{entry + 0x8a:#x}/0',
                  'by-value directory release')
            check(all(img.dynamic[rip(fn[entry + k])] == (6, 0, 'free') for k in (0x42, 0x99)),
                  'by-value directory cleanup')
    check(checks['force_owned'] == [0] and checks['scan'] ==
          ([] if mode == 'standalone' else [0x1546, 0x1551, 0x15a2]), 'typed scan call edges')
    if mode != 'integrated':
        return checks
    root, n = names['release_arc']
    arc = code(img, root, n)
    check(text(arc[root + 5]) == 'lock dec qword ptr [rdi]' and arc[root + 9].mnemonic == 'jne'
          and target(arc[root + 9]) == root + 0x14, 'strong release')
    slow = relative(img, rip(arc[root + 14]))
    check(any('drop_slow' in k and a == slow for k, (a, _) in names.items()), 'Arc last-owner path')
    f = code(img, slow)
    check(extent(img, slow) == 179 and text(f[slow + 5]) == 'mov rbx, qword ptr [rdi]' and
          relative(img, rip(f[slow + 8])) == force, 'last owner forces same cell')
    check(landing(img, slow, f[slow + 8]) == f'{slow + 0x72:#x}/0', 'Arc force cleanup landing')
    for p in (slow + 14, slow + 0x75):
        run(f, p, 'cmp qword ptr [rbx + 0x10], 0', f'je {p + 17:#x}', 'mov rdi, qword ptr [rbx + 0x18]')
        check(img.dynamic[rip(f[p + 11])] == (6, 0, 'free'), 'Arc directory buffer free')
    run(f, slow + 0x1f, 'lea r15, [rbx + 0x28]', 'mov rdi, r15')
    singleton = relative(img, rip(f[slow + 0x26]))
    check(any('Singleton' in k and a == singleton for k, (a, _) in names.items()), 'registration release')
    run(f, slow + 0x86, 'lea rdi, [rbx + 0x28]')
    cleanup = target(f[slow + 0x8a])
    check(any('drop_in_place' in k and 'Singleton' in k and a == cleanup for k, (a, _) in names.items()),
          'registration cleanup')
    check(landing(img, slow, f[slow + 0x8a]) == f'{slow + 0xad:#x}/1' and
          target(f[slow + 0xa8]) == img.plt_slot('_Unwind_Resume')[0], 'Arc resume / nested cleanup')
    checks.update(arc_size=extent(img, slow), arc_force=8, arc_landing=0x72)
    return checks
