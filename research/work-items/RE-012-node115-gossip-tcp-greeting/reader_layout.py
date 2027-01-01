"""Compare the historical #115 bincode layout with the initial greeting decoder."""
import argparse
import ast
import json
from pathlib import Path
import subprocess
from verify import HERE, SHA256, body, compare, digest, load_image, object_functions, require

PRIMITIVE = HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-identity" / "verify.py"
BOOL = """
impl Decode for bool {
    fn decode<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>) -> Result<Self, DecodeError> {
        match u8::decode(decoder)? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(DecodeError::InvalidBooleanValue(other)),
        }
    }
}
"""


def build(out):
    # The prior primitive comparison isolated u8. The native greeting
    # inlines that read and has two out-of-line u32 calls.
    tree = ast.parse(PRIMITIVE.read_text())
    lib, = [ast.literal_eval(s.value) for s in tree.body if isinstance(s, ast.Assign)
            and isinstance(s.targets[0], ast.Name) and s.targets[0].id == "BINCODE_FORK_LIB_RS"]
    old = "impl Decode for u8 {\n    #[inline(never)]"
    require(lib.count(old) == 1, "u8 probe identity")
    out.mkdir(parents=True, exist_ok=True)
    (out / "peer_reader.rs").write_text(lib.replace(old, old.replace("(never)", "")) + BOOL)
    (out / "greeting.rs").write_bytes((HERE / "reader_layout.rs").read_bytes())
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1"]
    subprocess.run(flags + ["--crate-type=rlib", "-Cembed-bitcode=yes", "peer_reader.rs"], cwd=out, check=True)
    subprocess.run(flags + ["--crate-type=cdylib", "--emit=obj,link", "--extern",
                            "peer_reader=libpeer_reader.rlib", "-Clto=thin", "-Csave-temps", "greeting.rs"],
                   cwd=out, check=True)
    obj, = out.glob("greeting.greeting.*o")
    found, = [(code, rels) for names, code, rels in object_functions(obj.read_bytes())
              if any("TcpGreeting$u20$as$u20$peer_reader..Decode" in n for n in names)]
    return found


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    im = load_image()
    raw = body(im, 0x2ce1590)
    one, two = [build(args.out / name) for name in ("one", "two")]
    require(one == two, "two builds differ")
    code, fields = one
    masks = [dict(offset=o, kind=t, width=4, addend=a) for o, t, a in fields]
    result = compare(code, raw, masks)
    require(len(code) == len(raw) == 414 and not result["relocation_qualified"], "revisit decoder result")
    record = dict(target_sha256=SHA256, primitive_sha256=digest(PRIMITIVE.read_bytes()),
                  native_hex=raw.hex(), source_hex=code.hex(), comparison=result, relocations=masks)
    path = HERE / "reader-layout.json"
    content = json.dumps(record, indent=2, sort_keys=True)+"\n"
    if args.write:
        path.write_text(content)
    require(path.read_text() == content, "layout result drift")
    print("Two matching builds, 414 bytes,", result["raw_equal_bytes"], "raw equal,",
          len(result["non_relocation_difference_offsets"]), "non-relocation differences, no credit")
