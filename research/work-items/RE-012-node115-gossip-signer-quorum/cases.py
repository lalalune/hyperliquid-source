"""RE-012. Derive list policy cases by interpreting #115 signer decisions."""
import csv
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2]/"tools"))
from policy import Policy, LEFT, RIGHT, Panicked, SHA256, load_image


def lists(run):
    reference = {"builder_a": [], "builder_b": []}
    source = HERE.parent/"staking-listed-set-btree-115/listed-keys.tsv"
    with source.open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            reference[row["builder"]].append(bytes.fromhex(row["inserted_key_from_immediates"]))
    tables = {}
    for side in LEFT, RIGHT:
        for chain in range(4):
            run.init()
            if chain == 0 and side == LEFT:
                try:
                    run.check(side, chain, [])
                except Panicked:
                    assert 0x14cdaf4 in run.machine.seen and run.calls == 0
                else:
                    raise AssertionError("local signer set")
                continue
            keys = run.build(side, chain)
            if side == RIGHT:
                assert run.threshold == 1
                assert keys == sorted(reference["builder_b" if chain == 3 else "builder_a"])
            assert len(keys) == len(set(keys))
            tables[side, chain] = keys
    return tables


def inputs(keys, foreign):
    for mask in range(1 << len(keys)):
        subset = [key for i,key in enumerate(keys) if mask & (1 << i)]
        yield "subset", subset
        yield "duplicated", subset[::-1] * 3
        yield "errors", [None, bytes(20)] + subset + [bytes([255])*20, None]
        yield "foreign", subset + foreign
    for i,key in enumerate(keys):
        for byte in range(20):
            changed = bytearray(key)
            changed[byte] ^= 1
            yield "changed", [bytes(changed)] + keys[:i] + keys[i+1:]
            yield "single", [bytes(changed)]
        yield "same", [key] * 65


def derive(run, tables):
    pool = set(addr for group in tables.values() for addr in group)
    assert len(pool) == 15
    lines = ["side\tchain\ttest\taddresses\tpassed\trecoveries\trejected\tlogs\tfirst_failed"]
    for (side, chain), keys in tables.items():
        label = 'left' if side == LEFT else 'right'
        for name, addresses in inputs(keys, sorted(pool.difference(keys))):
            run.cmp_mode = "sign" if len(lines)%2 else "difference"
            result = run.check(side, chain, addresses)
            distinct = len(set(keys).intersection(addresses))
            expected = 3*distinct > 2*len(keys) if side == LEFT else distinct >= 1
            assert result == expected, (side, chain, addresses)
            assert run.errors == sum(a not in keys for a in addresses)
            addrs = ','.join('-' if a is None else a.hex() for a in addresses)
            lines.append(f"{label}\t{chain}\t{name}\t{addrs}\t{result}\t{run.calls}\t{run.errors}\t{run.logs}\t{run.first}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    run = Policy(load_image())
    tables = lists(run)
    cases = derive(run, tables)
    target = HERE/"cases.tsv"
    if sys.argv[1:] == ["--write"]:
        target.write_text(cases)
    assert target.read_bytes() == cases.encode()
    print(SHA256, len(cases.splitlines())-1, "list cases", run.machine.steps, "steps",
          len(run.machine.seen), "instruction addresses")
