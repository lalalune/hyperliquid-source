"""Print the direct callers of 0x56365d0 and any Location-like .rs strings each caller FDE loads (static read only).

Usage from the repository root:
  python3 -B research/work-items/RE-008-node115-consensus-qc-error-drop-cgu16-bytes/print_caller_locations.py
A rip-relative lea target is read as (pointer, length); it is printed when the pointed-to bytes end in .rs.
"""
import struct, sys
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild as R  # noqa: E402

TARGET = 0x56365d0


def main():
    data = R.target_data()
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    callers = R.direct_callers(data, TARGET)
    print('direct calls', len(callers))
    owner = {}
    for c in callers:
        (ext,) = R.fde_extent(data, c['pc'])
        owner[c['pc']] = (ext['start'], ext['end'])
    for start, end in sorted(set(owner.values())):
        files = set()
        for ins in md.disasm(R.va_bytes(data, start, end - start), start):
            if ins.mnemonic != 'lea' or 'rip' not in ins.op_str:
                continue
            disp = int(ins.op_str.split('rip')[1].split(']')[0].replace(' ', ''), 16)
            dest = ins.address + ins.size + disp
            try:
                ptr, n = struct.unpack('<QQ', R.va_bytes(data, dest, 16))
                if 3 < n < 200 and R.va_bytes(data, ptr, n).endswith(b'.rs'):
                    files.add(R.va_bytes(data, ptr, n).decode())
            except ValueError:
                pass
        n_calls = sum(1 for v in owner.values() if v == (start, end))
        print(hex(start), end - start, 'calls', n_calls, 'rs-locations', sorted(files))


if __name__ == '__main__':
    main()
