"""Static #115 SendAsset / AgentSendAsset shared admission selector."""
import argparse
from functools import partial
import importlib.util
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
EVM = HERE.parent / 'RE-010-node115-dispatch-low-evm-keys'
spec = importlib.util.spec_from_file_location('evm_keys_115', EVM / 'verify.py')
evm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evm)
v = evm.v
check, read, sha = v.check, v.read, v.sha
START, SIZE = 0x2c36940, 431
# Both venue lookups use the binding independently observed in arm 75.
DEX = (*evm.DEX[:-1], 0x23993a8)
FIELDS = [(44, *DEX), (86, *DEX), (279, *evm.TOKEN), (331, *evm.COLLECT),
          (354, *evm.ERROR), (369, *evm.ALLOC), (392, *evm.COPY), (427, *evm.ERROR)]
build = partial(evm.build, HERE, 'endpoint_keys', SIZE, FIELDS)
validate = partial(evm.validate, size=SIZE, bindings=FIELDS)


def replay(elf, fdes, record, source):
    check(fdes[START] == START + SIZE and fdes[0x2bdb5b0] == 0x2bdb911 and
          fdes[0x2c09980] == 0x2c09fed and fdes[0x23992e0] == 0x2399496, 'FDE bounds')
    table = 0x60a080
    check(read(elf, 0x2bdb5c8, 7) == b'\x48\x8d\x0d' + struct.pack('<i', table-0x2bdb5cf),
          'table reference')
    callers = []
    for index, block, wrapper in [(69, 0x2bdb745, 0x246d020), (81, 0x2bdb7f9, 0x2392180)]:
        arm = table + struct.unpack('<i', read(elf, table + index*4, 4))[0]
        check(arm == block and fdes[wrapper] == wrapper+122, 'arm and guard extent')
        check(v.dest(read(elf, arm+7, 5), arm+7, 1, 4) == wrapper, 'router call')
        call = wrapper+108
        check(v.dest(read(elf, call, 5), call, 1, 4) == START, 'shared handler')
        callers.append(dict(index=index, arm=arm, wrapper=wrapper, call=call))
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    validate(source, record['compiled_start'], fields, 'compiled')
    validate(target, START, fields, 'target')
    evm.verify_callees(elf, fdes, fields, FIELDS)
    metrics = v.compare(source, target, fields)
    check(metrics['relocation_qualified'], 'non-relocation difference')
    record.update(metrics, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex(), callers=callers)
    return target


def controls(record, source, target):
    count = 0
    fields = record['relocations']
    for side, base, body in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for field in fields:
            bad = bytearray(body)
            bad[field['offset']] ^= 1
            try:
                validate(bad, base, fields, side)
            except ValueError as err:
                check(str(err) == 'wrong destination', 'control failed for unrelated reason')
                count += 1
            else:
                raise ValueError('redirected call accepted')
    bad = bytearray(source)
    bad[112] ^= 1
    check(not v.compare(bad, target, fields)['relocation_qualified'], 'disable guard mutation accepted')
    return count + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'records.json'
    body_path = HERE / 'rebuilt.hex'
    if args.rebuild or args.write:
        record, source = build()
        check((record, source) == build(), 'two builds differ')
        print('Two fresh offline builds agree on the function, fields and callee hashes.')
    else:
        record = json.loads(path.read_text())
        source = bytes.fromhex(body_path.read_text())
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        target = replay(ELFFile(handle), fdes, record, source)
    paths = [HERE / name for name in ("Cargo.toml", "Cargo.lock", "main.rs")]
    paths += [EVM / "venue/lib.rs", EVM / "venue/Cargo.toml", EVM / "verify.py"]
    SPOT, spot = evm.SPOT, evm.spot
    paths += [SPOT / "lookup/lib.rs", SPOT / "lookup/Cargo.toml", SPOT / "verify.py", spot.BASE]
    hashes = {str(path.relative_to(v.ROOT)): sha(path.read_bytes()) for path in paths}
    record.update(target_sha256=v.SHA, inputs=hashes, build=v.BUILD)
    print(HERE.name, v.SHA)
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2, sort_keys=True) + '\n'
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + '\n')
    check(text == path.read_text() and source.hex() + '\n' == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
