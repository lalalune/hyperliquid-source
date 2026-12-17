"""RE-005 #3912. Compare direct and multisig message digests with node #115."""
import importlib.util
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent/"RE-005-i3912-eip712-struct-hash-fields"
sys.path.insert(0, str(HERE.parent/"RE-010-i3912-payload-recovery"))
from check import model, require


def module(name, directory):
    spec = importlib.util.spec_from_file_location(name, directory/"verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


fields = module("hash_fields", PRIOR)
signed = module("signing", HERE.parent/"RE-005-node115-action-signing")
IDS = (0, 1, 42161, (1 << 64)-1, 1 << 64, 1 << 255, (1 << 256)-1,
       int.from_bytes(bytes(range(1, 33)), "little"))
B = fields.B


def driver():
    source = (PRIOR/"driver.rs").read_text()
    require(source.count("::struct_hash as") == source.count("U256::from(42161u64)") == 40,
            "field harness")
    limbs = [struct.unpack("<4Q", i.to_bytes(32, "little")) for i in IDS]
    values = ", ".join(f"U256({list(n)})" for n in limbs)
    return (source.replace("the struct hash", "the final digest")
            .replace("::struct_hash as", "::encode_eip712 as")
            .replace("U256::from(42161u64)", "cid")
            .replace("fn main() {", "fn main() {\n    for cid in ["+values+"] {") + "}\n")


def sample(chain_id, cid, layout):
    selectors = {"hyperliquidChain": 3, "choice": 1, "category": 2,
                 "abstraction": 1, "addressEncoding": 1}
    buf = bytearray(512)
    buf[cid:cid+32] = chain_id.to_bytes(32, "little")
    strings = []
    for name, (kind, pos) in layout.items():
        if name in selectors:
            buf[pos] = selectors[name]
        elif kind == "string":
            ptr = model.STR_AREA+len(strings)*64
            strings.append((ptr, b"s"))
            struct.pack_into("<3Q", buf, pos, 1, ptr, 1)
        elif kind == "bytes":
            ptr = model.STR_AREA+512
            strings.append((ptr, b"\1\2"))
            struct.pack_into("<4Q", buf, pos, 0x6403fc0, ptr, 2, 0)
        elif kind == "address":
            buf[pos:pos+20] = b"\1"*20
        elif kind == "bytes32":
            buf[pos:pos+32] = b"\7"*32
        elif kind == "uint64":
            struct.pack_into("<Q", buf, pos, 5)
        elif kind == "uint32":
            struct.pack_into("<I", buf, pos, 7)
        else:
            require(kind == "bool", kind)
            buf[pos] = 1
    return buf, strings


def inputs(img):
    require(model.SHA256 == B.TARGET_SHA256 == signed.TARGET, "input digests")
    layouts = signed.layouts()
    specs = {int(s["start"], 16): s for s in B.SPECS}
    result = {}
    for t in model.find_triples(img):
        builder = t["builder"]
        if builder not in specs:
            continue
        spec = specs[builder]
        key = spec["name"], "outer_signer" in spec["keys"]
        va, cid, _ = layouts[key]
        require(t["wrapper"] == va and builder not in result, "paired wrapper and builder")
        result[builder] = dict(start=va, action=key[0], multi=key[1], cid=cid,
                               builder=builder, builder_slot=t["builder_slot"],
                               struct_hash=t["hash"], slot=t["slot"])
    require(len(result) == len(layouts) == len(specs) == 40 and
            len({r["start"] for r in result.values()}) == 40, "action inventory")
    return result


def replay(img, rows):
    oracle = signed.Oracle(img)
    layouts = signed.layouts()
    values = {}
    for spec in B.SPECS:
        key = int(spec["start"], 16)
        row = rows[key]
        va, cid, layout = layouts[row["action"], row["multi"]]
        message = bytes.fromhex(fields.expected_struct_hash(spec))
        for i, chain_id in enumerate(IDS):
            data, strings = sample(chain_id, cid, layout)
            preimage = b"\x19\x01"+model.domain_separator(chain_id)+message
            expected = model.keccak256(preimage).hex()
            digest = oracle.wrapper(va, data, strings)
            require(digest == expected and oracle.rig.updates[-1] == preimage and
                    B.encode_type(spec).encode() in oracle.rig.updates, ("digest", hex(va), i))
            values[key, i] = digest
        require(len({values[key, i] for i in range(len(IDS))}) == len(IDS), "chain id ignored")
    require(len(set(values.values())) == len(values) == 320, "direct and multi digest separation")
    return "".join(f"{s['start']} {values[int(s['start'], 16), i]}\n"
                   for i in range(len(IDS)) for s in B.SPECS).encode()
