"""Compare the two control-flow graphs through the line sink, without running them."""
from collections import Counter, deque
import itertools

from origins import APPEND, FIELDS, SEQ, STATE, WRITER, q, r, require
from verify_report import LOCAL_WRITER, identity

# Symbolic tokens for the output of calls, in addition to literal byte stores.
TOKENS = {r.STAMP: "T", STATE: "V", SEQ: "M", APPEND: "]"}
TEXT = {0x4597C8: "Snapshot", 0x45A20C: "Diff", q.HEX: "K"}
LIMIT = 4


def words():
    for n in range(LIMIT+1):
        for choices in itertools.product(('{"Snapshot":M}', '{"Diff":["K",V]}'), repeat=n):
            yield '[T,[' + ','.join(choices) + ']]\n'


def calls(seq, expected):
    queue = iter(expected)
    result = {}
    for op in seq:
        if "rip" in op.op_str or op.mnemonic == "call":
            off = op.address+op.size-4
            pos, target = next(queue, (None, None))
            require(off == pos, "instruction displacement")
            result[op.address] = target
    require(next(queue, None) is None, "unaccounted references")
    return result


def graph(data, refs, sites):
    if len(data) == len(r.body(WRITER)):
        expected = q.stream.target().frame(WRITER)["sites"]
        require([tuple(x) for x in sites] == list(expected), "complete exception table")
    seq = r.decode(data)
    require(sum(i.size for i in seq) == len(data), "instruction coverage")
    index = {i.address: i for i in seq}
    links = calls(seq, refs)
    edges, exits, markers, branch = {}, set(), {}, []
    label = None
    for op in seq:
        pc = op.address
        next_pc = pc+op.size
        if op.mnemonic == "mov" and op.op_str.startswith("byte ptr ["):
            token = chr(int(op.op_str.split(", ")[1], 16))
            require(token in '[]{}":,\n', "unexpected punctuation")
            markers[pc] = token
        dest = links.get(pc)
        if dest in TEXT:
            require(label is None, "pending string")
            label = TEXT[dest]
        if dest == r.ESC:
            require(label is not None and op.mnemonic == "call", "string without source")
            markers[pc] = label
            label = None
        if dest in TOKENS:
            require(op.mnemonic == "call", "serializer operation")
            markers[pc] = TOKENS[dest]
        if dest == q.LINE:
            exits.add(pc)
        if op.mnemonic.startswith("j"):
            target = int(op.op_str, 16)
            require(target in index, "internal branch")
            branch.append([pc, op.mnemonic, target])
            following = [target] if op.mnemonic == "jmp" else [target, next_pc]
        elif op.mnemonic == "ret" or dest in (r.RESUME, 0x64DF498, q.LINE):
            following = []
        else:
            following = [next_pc]
        require(all(x in index for x in following), "non-instruction successor")
        edges[pc] = following
    require(len(exits) == 1 and label is None, "one line output")
    bounds = set(index) | {len(data)}
    for pc, size, pad, _ in sites:
        require(pc in index and pc+size in bounds and (not pad or pad in index), "exception bounds")

    # Follow both sides of each branch, coalescing states that reached the
    # same instruction with the same sequence of writes. This records paths,
    # without asserting that each combination of register tests is feasible.
    queue = deque([(0, "", 0)])
    seen, complete = set(), set()
    while queue:
        pc, word, events = queue.popleft()
        key = pc, word
        if key in seen:
            continue
        seen.add(key)
        marker = markers.get(pc, "")
        if marker in ("Snapshot", "Diff"):
            events += 1
            if events > LIMIT:
                continue
        word += marker
        require(len(word) <= 128 and len(seen) < 100000, "unbounded report path")
        if pc in exits:
            complete.add(word)
        for following in edges[pc]:
            queue.append((following, word, events))
    require(complete == set(words()), f"output paths {len(complete)}")
    return dict(instructions=len(seq), branches=branch, sites=sites,
                tokens=sorted(Counter(markers.values()).items()), paths=len(complete))


def compare(source, fields, frame):
    native = r.body(WRITER)
    require((len(source), len(native)) == (3606, 3500), "full unequal writer extents")
    compiled = []
    for f, dest in zip(fields, LOCAL_WRITER, strict=True):
        at = f["offset"]
        require((f["width"], f["addend"], f["destination"]) == (4, -4, dest)
                and (f["kind"], f["role"]) == identity(dest)
                and source[at:at+4] == bytes(4), "object reference")
        compiled.append((at, dest))
    target = list(zip(q.offsets(WRITER), FIELDS[WRITER], strict=True))
    left = graph(source, compiled, frame["sites"])
    right = graph(native, target, q.stream.target().frame(WRITER)["sites"])
    print("output paths", left["paths"], right["paths"], "branches", len(left["branches"]),
          len(right["branches"]), "sites", len(left["sites"]), len(right["sites"]))
    return dict(start=WRITER, source_length=len(source), target_length=len(native),
                source_sha256=r.sha(source), target_sha256=r.sha(native), fields=fields,
                application=left, node=right)
