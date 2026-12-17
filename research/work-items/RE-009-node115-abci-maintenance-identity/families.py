"""Compare only native #115 siblings. These are not compiler matches."""
import argparse
import json
from dispatch import HERE, Target, location, operands, require, sha

# apply, lower-height branch, failure, root, snapshot, writer, path slice
PATHS = (
    (0x2d23610, 0x2d236c3, 0x2d2523c, 0x2d25620, 0x22ed1f0, 0x26a23d0, 0x642d328),
    (0x5a04e40, 0x5a04ede, 0x5a062d4, 0x5a07ec0, 0x5485a60, 0x4e49960, 0x64aa220),
    (0x5a06600, 0x5a066a9, 0x5a07b40, 0x5a08720, 0x5485f80, 0x4e45a30, 0x64aa220),
)
PAIRS = (
    (0x54848e0, 0x54851a0, 25, [(0x55f4d60, 0x55f4760)]),
    (0x5485a60, 0x5485f80, 0, [(0x4e49960, 0x4e45a30)]),
    (0x5a07ec0, 0x5a08720, 9, [(0x548dad0, 0x548d8c0), (0x5485a60, 0x5485f80),
                                (0x56141f0, 0x56150d0)]),
)
ASSERT = b"assertion failed: freeze_height >= self.locus.context.height()"


def decode(t, start):
    body = t.body(start)
    code = t.disassemble(start, body)
    return body, code, operands(code, start, start + len(body))


def path(t, apply, branch, failure, root, snapshot, writer, label):
    _, code, refs = decode(t, apply)
    ins = {i.address: i for i in code}
    require(ins[branch].mnemonic == "jb" and ins[branch].op_str == hex(failure), hex(branch))
    require(ins[branch+ins[branch].size].mnemonic == "je", "equal branch")
    err = [(i, va) for i, va in refs.values() if failure <= i.address < failure+32]
    require(t.read(err[0][1], len(ASSERT)) == ASSERT and
            location(t, err[1][1]) == "exchange.rs:607:17" and
            t.relative[err[2][1]] == 0x1680e60, "freeze assertion")
    to_root, = [i.address for i, d in refs.values() if i.mnemonic == "call" and d == root]
    _, _, root_refs = decode(t, root)
    to_snapshot, = [i.address for i, d in root_refs.values() if i.mnemonic == "call" and d == snapshot]
    _, _, pub = decode(t, snapshot)
    calls = [(i.address, t.relative.get(d, d)) for i, d in pub.values() if i.mnemonic == "call"]
    require([d for _, d in calls[:6]] == [0x38d8240, 0x2c7d5f0 if apply == 0x2d23610 else 0x5942870,
                                         writer, 0x1505a50, 0x38d7f20, 0x1629690], "publish order")
    require(label in {d for _, d in pub.values()} and t.read(t.relative[label], 10) == b"abci_state"
            and int.from_bytes(t.read(label+8, 8), "little") == 10, "abci_state slice")
    locations = {location(t, d): i.address for i, d in pub.values() if location(t, d)}
    require(locations["state.rs:201:9"] < calls[3][0] and
            locations["state.rs:201:32"] < next(a for a, d in calls if d == 0x1680c30), "publication sites")
    print(hex(apply), hex(branch), "jb", hex(failure), "exchange.rs:607:17",
          hex(to_root), "->", hex(root), hex(to_snapshot), "->", hex(snapshot), "state.rs:201")
    return dict(apply=apply, lower_height_branch=branch, failure=failure, assertion_literal=err[0][1],
                assertion_location=err[1][1], root_call=to_root, root=root, publish_call=to_snapshot,
                publish=snapshot, path_label=label, sites=locations, publish_calls=calls)


def pair(t, a, b, expected_count, expected_targets):
    x, left, fx = decode(t, a)
    y, right, fy = decode(t, b)
    require(len(x) == len(y) and list(fx) == list(fy), hex(a))
    changed = [(fx[o][1], fy[o][1]) for o in fx if fx[o][1] != fy[o][1]]
    require(changed == expected_targets, changed)
    # Check every byte outside decoded operands. This is a structural
    # comparison between native functions, never an allowed registry mask.
    outside = {j for pos in fx for j in range(pos, pos+4)}
    shifts = []
    for i, j in zip(left, right, strict=True):
        off = i.address - a
        require(off == j.address - b and i.size == j.size and i.mnemonic == j.mnemonic, hex(i.address))
        if all(u == v or off+k in outside for k, (u, v) in enumerate(zip(i.bytes, j.bytes))):
            continue
        if i.mnemonic == "add":
            require(i.op_str.startswith("r14, ") and i.imm_size == j.imm_size == 4, i.op_str)
            at = i.imm_offset
            require(at == j.imm_offset, "immediate field")
        else:
            at = i.disp_offset
            require(at == j.disp_offset and at > 0, i.op_str)
        require(i.bytes[:at] == j.bytes[:at] and i.bytes[at+4:] == j.bytes[at+4:], "other changes")
        old, new = [int.from_bytes(ins.bytes[at:at+4], "little") for ins in (i, j)]
        require(new - old == 0xb70, (i.op_str, j.op_str))
        shifts.append(dict(site=hex(i.address), other_site=hex(j.address), field=off+at,
                           left=hex(old), right=hex(new), mnemonic=i.mnemonic))
    require(len(shifts) == expected_count, hex(a))
    print(hex(a), hex(b), len(x), "bytes each", len(fx), "external operands",
          len(changed), "retargeted", len(shifts), "fields shifted by 0xb70")
    return dict(left=a, right=b, size=len(x), left_sha256=sha(x), right_sha256=sha(y),
                changes=shifts, external=[dict(offset=o, left=hex(fx[o][1]), right=hex(fy[o][1])) for o in fx])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Target()
    result = dict(target_sha256=sha(target.data), paths=[path(target, *r) for r in PATHS],
                  native_pairs=[pair(target, *r) for r in PAIRS])
    dest = HERE / "families.json"
    data = (json.dumps(result, indent=2)+"\n").encode()
    if args.write:
        dest.write_bytes(data)
    require(dest.read_bytes() == data, dest.name)
    print(dest.name, sha(data))
