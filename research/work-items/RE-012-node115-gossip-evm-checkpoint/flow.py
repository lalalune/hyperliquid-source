"""Trace the receiver CFG over supplied storage results and decoded messages."""
from byte_progress import require

# Explicit boundary inputs for the already studied frame reader. E is its
# malformed-frame variant. P is a one-row page, B is empty. T is Done.
MESSAGES = ('T', 'PPT', 'PBT', 'PPT', 'T', 'PET')
EVENTS = {
    0x2ad8fde:'D', 0x2ad90ac:'D', 0x2ad90dc:'R', 0x2ad9269:'O',
    0x2adbd48:'S', 0x2ad965e:'C', 0x1505a69:'F', 0x1505b37:'M',
    0x2ad9a4d:'X', 0x2adb3bb:'X', 0x2ad9d52:'D', 0x2ad9d82:'R',
}
# Select an ordinary ready poll, allocated frame, successful diagnostic
# formatting, valid fd, cold logger already initialized and regular parent.
# The parent path resolver has its own result tag and does not use the
# receiver's readiness or storage outcome flags.
OTHER_TAKEN = {0x2ad94b0, 0x2ad9957, 0x2ad99a8, 0x2ad9be4, 0x2ad9d03,
               0x2ad9d27, 0x2adb379, 0x2adb39d, 0x2adaf55, 0x1505ae2, 0x1505b02}
OTHER_FALL = {0x2ad915e,0x2ad924e,0x2ad9470,0x2ad9490,0x2ad9495,0x2ad955a,
              0x2ad9593,0x2ad96b9,0x2ad96ff,0x2ad9786,0x2ad979e,0x2ad9815,
              0x2ad985b,0x2ad98ee,0x2ad9936,0x2ad9a17,0x2ad9a5c,0x2ad9b63,
              0x2ad9bc5,0x2adaf29,0x2adb3c7,0x1505a7d,0x1505abd,0x1505acd}
POLARITY = {
    0x2ad8fe6:'je',0x2ad90b4:'je',0x2ad90e4:'je',0x2ad9283:'jne',
    0x2ad9534:'jne',0x2ad9580:'je',0x2ad9639:'jne',0x2adaf10:'jne',
    0x2adbd62:'je',0x1505a71:'je',0x2ad9771:'je',0x2ad9ac9:'je',
    0x2ad9d5a:'je',0x2ad9d8a:'je',
}


def project(code, case, flags, visited, flip=None):
    def imm(pc):
        return code[pc].operands[-1].imm
    pc, tag, trace, frames, msg = 0x2ad8f6a, None, '', MESSAGES[case], None
    error = False
    for _ in range(1800):
        if pc == 0x2ad9d9c:
            require(tag is not None, 'uninitialized result')
            return trace, 1 if frames else 42
        visited.add(pc)
        ins = code[pc]
        nxt = pc+ins.size
        if pc in EVENTS:
            trace += EVENTS[pc]
        if pc == 0x2ad9366:
            require(bool(frames), 'read beyond Done')
            msg, frames = frames[0], frames[1:]
        if pc == 0x2adae38:
            # Duration bookkeeping only. Resume at the batch length test.
            pc = 0x2adaf0d
            continue
        if pc == 0x2adafaa:
            # One tiny row. Staging and charging verified by the receiver
            # packet. Take the destination of its admitted total branch.
            require(msg == 'P', 'staged unexpected row')
            pc = imm(0x2adb121)
            continue
        if pc == 0x2ad9768:
            pc = 0x1505a50
            continue
        if pc == 0x1505b4d:
            pc = 0x2ad976e
            continue
        if pc in (0x2ad9a81,0x2adb3ec):
            tag = imm(pc)
        if pc == 0x1505b37:
            error = bool(flags & 32)
        if ins.mnemonic == 'jmp':
            nxt = imm(pc)
        elif pc in POLARITY:
            require(ins.mnemonic==POLARITY[pc], f'branch at {pc:#x}')
            if pc == 0x2ad8fe6: equal = not flags & 1
            elif pc == 0x2ad90b4: equal = not flags & 2
            elif pc in (0x2ad90e4,0x2ad9d8a): equal = not flags & 4
            elif pc == 0x2ad9283: equal = case == 4
            elif pc == 0x2ad9534: equal = msg != 'E'
            elif pc == 0x2ad9580: equal = msg == 'E'
            elif pc == 0x2ad9639: equal = msg == 'T'
            elif pc == 0x2adaf10: equal = msg == 'B'
            elif pc == 0x2adbd62: equal = not (case == 3 and trace.count('S') == 2)
            elif pc == 0x1505a71: equal = not flags & 16
            elif pc == 0x2ad9771: equal = not error
            elif pc == 0x2ad9ac9: equal = tag == imm(0x2ad9ac1)
            elif pc == 0x2ad9d5a: equal = not flags & 8
            else: raise AssertionError(pc)
            if (equal == (ins.mnemonic=='je')) != (pc==flip):
                nxt = imm(pc)
        elif ins.mnemonic.startswith('j'):
            require(pc in OTHER_TAKEN | OTHER_FALL, f'unmodeled condition {pc:#x}')
            if pc in OTHER_TAKEN:
                nxt = imm(pc)
        pc = nxt
    raise ValueError('trace did not finish')


def replay(code):
    visited, cases, paths = set(), [], {}
    for case in range(6):
        for flags in range(64):
            path = set()
            events, next_byte = project(code,case,flags,path)
            visited |= path
            cases.append(f'{case} {flags} {events} {next_byte}\n')
            paths[case,flags] = path
    require(POLARITY.keys() <= visited and EVENTS.keys() <= visited, 'branch coverage')
    # Include disposal branches that leave externally identical results.
    controls = {}
    for pc in POLARITY:
        for (case, flags), good in paths.items():
            if pc not in good:
                continue
            bad = set()
            try:
                project(code,case,flags,bad,pc)
            except (AssertionError,ValueError):
                pass
            if good != bad:
                controls[hex(pc)] = [case, flags]
                break
        require(hex(pc) in controls, f'unobserved control {pc:#x}')
    return ''.join(cases), visited, controls
