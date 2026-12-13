"""Join the three #115 signer entries to the public recovery model and two Rust links."""
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-010-node115-action-public-recovery")))
import traces as curve
sys.path.insert(0, str(HERE.with_name("RE-010-node115-rmp-signable")))
import vectors as rmp

signing, model, require = curve.signing, curve.model, curve.require
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = ROOT/"work/action-wire-115/entry-proof"
DIRECT, INNER, OUTER = 0x36aadf0, 0x421bb70, 0x3d38530
ENTRIES = (DIRECT, INNER, OUTER)
TYPED_ERROR = 0x4303490
AGENT_HASH, SEND_HASH = 0x14ceb60, 0x3bc9b20
ACT, OUT, CTX, SIG, TOKEN = model.ACT, model.OUT, model.ACT+512, model.ACT+768, model.ACT+1024
RDI, RSI, RDX, RCX, RAX = model.RDI, model.RSI, model.RDX, model.RCX, model.RAX


def samples():
    r, s, n = curve.R, curve.S, curve.N
    signatures = [(r, s, v) for v in (0, 1, 27, 28, 35, 36, 255, 2, 26, 29, 34)]
    signatures += [(0, s, 0), (r, 0, 28), (n, s, 36), (r, n, 27), (r, n-s, 1)]
    for i, row in enumerate(rmp.inputs()):
        if row[5] in (0, 1) and row[8] in (0, 1):
            yield row, signatures[(i+i//8) % len(signatures)]


def capture(oracle, recovery, entry, case, expected, mode=""):
    row, (r, s, v) = case
    chain, child, ctx, sigs, wrapper, suffix = rmp.native(row)
    native = curve.native(r, s, v, None)
    idx = ENTRIES.index(entry)
    record = (child, wrapper[32:72]+struct.pack("<Q", rmp.CHILD), wrapper)[idx]
    rig = oracle.rig
    rig.set_mode(rig.fast)

    def run(cpu, mem):
        events = []

        def recover(c):
            a = c.regs
            require(a[RSI] == SIG and mem.bytes_at(SIG, 65) == native, "signature forwarding")
            digest = mem.bytes_at(a[RDX], 32)
            require(digest.hex() == expected[idx], ("digest", hex(entry), row, digest.hex(), expected[idx]))
            if rig.fast:
                preimage = rig.updates[-1]
                require(len(preimage) == 66 and preimage[:2] == b"\x19\x01"
                        and model.keccak256(preimage) == digest, "typed preimage")
                require(rig.updates[0].endswith(suffix), "context")
            result, _ = curve.trace(recovery, (r, s, v, digest), False)
            if len(result) == 40:
                mem.put_bytes(a[RDI], b"\x00" + bytes.fromhex(result))
            else:
                mem.put_bytes(a[RDI], struct.pack("<B7xQ", 1, TOKEN))
                result = "126/"+result
            a[RAX] = a[RDI]
            events.append(("recovery", result))

        def typed_failure(c):
            # Force only the structure-hash error discriminant. The wrapper
            # renders this to Eip712Error::Message before converting to anyhow.
            mem.put_bytes(c.regs[RDI], struct.pack("<B7xQ16x", 1, (1 << 63)+2))
            c.regs[RAX] = c.regs[RDI]
            events.append("typed")

        def convert(c):
            p = c.regs[RDI]
            text = mem.bytes_at(mem.read(p+8, 8), mem.read(p+16, 8))
            require(text == b"Failed to make struct hash from values", ("typed error", text))
            events.append("convert")
            c.regs[RAX] = TOKEN

        def mismatch(c):
            # Inject inconsistent metadata at the constructor boundary.
            tmp = bytearray(80)
            tmp[72] = chain ^ int("chain" in mode)
            struct.pack_into("<Q", tmp, 64, row[7] ^ int("nonce" in mode))
            mem.put_bytes(c.regs[RDI], tmp)
            c.regs[RAX] = c.regs[RDI]
            events.append("inject")

        cpu.slots[curve.CURVE] = recover
        cpu.calls[TYPED_ERROR] = convert
        if mode == "typed":
            target = SEND_HASH if entry == OUTER else AGENT_HASH
            cpu.real = cpu.real - {target}
            cpu.slots[target] = typed_failure
        elif mode:
            require(entry == OUTER, "guard scope")
            cpu.real = cpu.real - {rmp.MULTI}
            cpu.calls[rmp.MULTI] = mismatch
        mem.put_bytes(ACT, record)
        mem.put_bytes(CTX, ctx)
        mem.put_bytes(SIG, native+b"padding")
        mem.put_bytes(rmp.CHILD, child)
        mem.put_bytes(rmp.SIG, sigs)
        mem.put_bytes(OUT, bytes([0xcc])*120)
        returned = cpu.run(entry, {RDI: OUT, RSI: ACT, RDX: chain, RCX: CTX, model.R8: SIG})
        if entry != DIRECT:
            require(returned == OUT, "sret")
        require(mem.bytes_at(OUT+112, 8) == bytes([0xcc])*8, "output canary")
        require(mem.bytes_at(SIG, 72) == native+b"padding" and mem.bytes_at(ACT, len(record)) == record,
                "input record")
        tag = mem.read(OUT, 2)
        if mode == "typed":
            require(events == ["typed", "convert"] and tag == 126 and mem.read(OUT+8, 8) == TOKEN,
                    ("typed error mapping", events, tag))
        elif mode:
            require(events == ["inject"] and tag == (147 if "chain" in mode else 96)
                    and not rig.updates, ("guard", events, tag))
        else:
            want = expected[idx+3]
            require(events == [("recovery", want)], (hex(entry), events, want))
            if want.startswith("126/"):
                require(tag == 126 and mem.read(OUT+8, 8) == TOKEN, "error payload")
            else:
                start = OUT+2
                if entry == OUTER:
                    require(mem.read(start, 1) == 1, "Some")
                    start += 1
                require(tag == 418 and mem.bytes_at(start, 20).hex() == want, "address")
        return tag
    return oracle.evaluate(run)


def main():
    image = model.load_image(expected=SHA)
    print(HERE.name, SHA, flush=True)
    for va in ENTRIES + (curve.CURVE, AGENT_HASH, SEND_HASH, TYPED_ERROR, rmp.MULTI, 0x44e5db0):
        print("FDE", *map(hex, image.exact_fde(va)))
    oracle = signing.Oracle(image)
    recovery = model.Rig(image)
    cases = list(samples())
    data = "".join(curve.native(*signature, None).hex()+" "+" ".join(map(str, row))+"\n"
                   for row, signature in cases)
    runs = [subprocess.check_output([BUILD/str(i)/"signing"], input=data, text=True) for i in (1, 2)]
    require(runs[0] == runs[1], "different ThinLTO links")
    records, tags, slow = [], [], 0
    for i, (case, values, line) in enumerate(zip(cases, runs[0].splitlines(), data.splitlines(), strict=True)):
        expected = values.split()
        require(len(expected) == 6, "driver output")
        for entry in ENTRIES:
            tag = capture(oracle, recovery, entry, case, expected)
            tags.append(tag)
            if i % 16 == i//16:
                oracle.rig.set_mode(False)
                require(tag == capture(oracle, recovery, entry, case, expected), "instruction-mode sponge")
                oracle.rig.set_mode(True)
                slow += 1
        records.append((*line.split(), *expected))
    for entry in ENTRIES:
        capture(oracle, recovery, entry, cases[0], [], "typed")
    for mode in ("chain", "nonce", "chain+nonce"):
        capture(oracle, recovery, OUTER, cases[0], [], mode)
    content = signing.table("signature_le index value asset buy chain has_expiry expiry nonce has_vault "
                            "count top direct_digest inner_digest outer_digest direct inner outer", records)
    file = HERE/"entries.tsv"
    if sys.argv[1:] == ["--write"]:
        file.write_text(content)
    require(file.read_text() == content, "stale vectors")
    print(len(records), "triples,", len(tags), "recoveries,", tags.count(418), "addresses,",
          tags.count(126), "failures,", slow, "additional instruction-mode digests")
    print("Three injected struct failures, three chain/nonce guard probes")
    print(file.name, curve.sha(file.read_bytes()))


if __name__ == "__main__":
    main()
