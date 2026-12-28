"""RE-001 #3914. Error precedence and explicit outflow amounts at 0x2bb7270."""
from collections import Counter
import sys

from outflow import cases, fixture, setup
from settlement import Settlement
from verify import HERE, OUT, SHA, cpu, require

AMOUNTS = (None, 0, 1, 19, 20, 100, 109, 500, 501, 1001, 1801)


def one(machine, inputs, amount, present=True):
    case, machine.mode, prepare = fixture(*inputs)
    case = (*case[:-1], int(present))
    machine.explicit = amount
    result = machine.evaluate(*case, prepare=prepare)
    if amount is not None:
        require(machine.iterations == 1 and result[:3] == (0, "-", str(amount)),
                "expected one unscaled attempt without initial conversion")
    tag, state = result[-2:]
    if tag == 3:
        return f"R{machine.memory.read(OUT + 8, 1)}"
    return "N" if tag == 2 else f"{tag},{state}"


def replay(image):
    machine = setup(Settlement(image))
    rows = ["index " + " ".join(map(str, AMOUNTS))]
    counts = Counter()
    for i, inputs in enumerate(cases()):
        outputs = [one(machine, inputs, amount) for amount in AMOUNTS]
        rows.append(" ".join([str(i), *outputs]))
        counts.update(v.split(",")[0] for v in outputs)
    require(machine.real <= machine.seen, "unseen settlement helper")
    print(sum(counts.values()), "settlements", dict(sorted(counts.items())))
    for op in (0, 3):
        inputs = next(c for c in cases() if c[0] == op)
        for amount in (None, 0, 1):
            require(one(machine, inputs, amount, False) == "R12", "absent reserve")
        print("op", op, "missing reserve rejected maximum, zero and one")
    for pc, old, new, i, amount in (
            (0x2BB9558, 1, 2, 0, 1),
            (0x2BBFC56, 2, 3, 47, 500),
            (0x2BB94C6, 4, 1, 65, 500)):
        require(image.blob[image.offset(pc)] == old, "refusal site")
        inputs = list(cases())[i]
        before = one(machine, inputs, amount)
        after = one(setup(Settlement(image, {pc: new})), inputs, amount)
        require((before, after) == (f"R{old}", f"R{new}"), "missed refusal")
        print(hex(pc), i, amount, before, after)
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    require(image.exact_fde(Settlement.entry) == (Settlement.entry, 0x2BB9893), "settlement extent")
    result = replay(image)
    path = HERE / "requested.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(path.read_text() == result, "stored outflow settlements")
