import importlib.util, pathlib, sys, types
for name in ("elf_index", "fde_extents", "artifacts", "foundation_millis"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["artifacts"].ROOT = pathlib.Path(".")
sys.modules["elf_index"].sections = lambda data: []
sys.modules["fde_extents"].fde_extents = lambda data: ([], [])
sys.modules["foundation_millis"].decode_export = lambda *a: None
path = pathlib.Path(__file__).resolve().parents[1] / "tools" / "element_argument_static.py"
spec = importlib.util.spec_from_file_location("elemod", path)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

# memcpy setup that passes the stack pointer itself as dst:
# mov %rsp,%rdi is a stack binding at disp 0, exactly like
# lea 0x0(%rsp),%rdi (and as the sibling
# tools/argument_producers_static.py _binding_before models it).
rows = {0x1000: (b"", "mov %rsp,%rdi"),
        0x1003: (b"", "lea 0x20(%rsp),%rsi"),
        0x1008: (b"", "mov $0xb0,%edx")}
dst, src, size = mod._memcpy_args(rows, 0x1010)
assert dst == 0, dst
assert src == 0x20, src
assert size == 0xb0, size
# A write to rsp itself must not become a copyable binding:
# sub $0x28,%rsp then mov %rsp,%rdi still binds stack disp 0.
rows2 = {0x2000: (b"", "sub $0x28,%rsp"),
         0x2004: (b"", "mov %rsp,%rdi")}
assert mod._binding_before(rows2, "rdi", 0x2010) == 0
print("ok")
