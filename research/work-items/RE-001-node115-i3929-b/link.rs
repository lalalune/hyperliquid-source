// MIT. ELF64 little-endian loader tables for the #115 import graph.
use std::{
    collections::HashMap,
    fs,
    io::{self, Read},
};
fn put(b: &mut Vec<u8>, v: impl AsRef<[u8]>) {
    b.extend(v.as_ref())
}
fn word(b: &mut Vec<u8>, v: u32) {
    put(b, v.to_le_bytes())
}
fn quad(b: &mut Vec<u8>, v: u64) {
    put(b, v.to_le_bytes())
}
#[derive(Default)]
struct Strings {
    bytes: Vec<u8>,
    names: HashMap<String, u32>,
}
impl Strings {
    fn add(&mut self, name: &str) -> u32 {
        let off = self.bytes.len() as u32;
        *self.names.entry(name.to_owned()).or_insert_with(|| {
            put(&mut self.bytes, name);
            self.bytes.push(0);
            off
        })
    }
}
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let mut strings = Strings::default();
    strings.add("");
    let mut syms = vec![0; 24];
    let mut vers = vec![0; 2];
    let mut ids = HashMap::new();
    let mut rela = vec![];
    let mut plt = vec![];
    let mut needed = vec![];
    let export = "_ZNKSt5ctypeIcE8do_widenEc";
    let weak = [
        "__cxa_finalize",
        "pidfd_spawnp",
        "posix_spawn_file_actions_addchdir_np",
        "pidfd_getpid",
        "statx",
        "getrandom",
        "__cxa_thread_atexit_impl",
        "copy_file_range",
        "__cxa_pure_virtual",
    ];
    let mut index = 0u64;
    let mut constructors = None;
    for line in input.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        match f[0] {
            "init_count" => constructors = Some(f[1].parse::<u64>().unwrap()),
            "import" => {
                index += 1;
                // String order precedes moving the only defined symbol to the hashable suffix.
                if index == 284 {
                    strings.add(export);
                }
                let name = f[1];
                let ty = match f[2] {
                    "FUNC" | "IFUNC" => 2,
                    "OBJECT" => 1,
                    "TLS" => 6,
                    "NOTYPE" => 0,
                    _ => panic!(),
                };
                let bind = if ty == 0 || weak.contains(&name) {
                    2
                } else {
                    1
                };
                word(&mut syms, strings.add(name));
                word(&mut syms, bind * 16 + ty);
                quad(&mut syms, 0);
                quad(&mut syms, 0);
                let next = ids.len() as u16 + 2;
                let id = if ty == 0 {
                    0
                } else {
                    *ids.entry((f[3], f[4])).or_insert(next)
                };
                put(&mut vers, id.to_le_bytes());
            }
            "JUMP_SLOT" => {
                let slot = 0x64ee158 + 24 + (plt.len() as u64 / 24) * 8;
                quad(&mut plt, slot);
                quad(&mut plt, index << 32 | 7);
                quad(&mut plt, 0);
            }
            "lib" => needed.push(strings.add(f[1])),
            "version" => {
                assert!(ids.contains_key(&(f[1], f[2])));
                strings.add(f[2]);
            }
            kind => {
                let code = match kind {
                    "64" => 1,
                    "GLOB_DAT" => 6,
                    "TPOFF64" => 18,
                    _ => panic!(),
                };
                quad(&mut rela, f[1].parse().unwrap());
                quad(&mut rela, index << 32 | code);
                quad(&mut rela, f[2].parse::<i64>().unwrap() as u64);
            }
        }
    }
    let first = (syms.len() / 24) as u32;
    word(&mut syms, strings.add(export));
    word(&mut syms, 15 << 16 | 0x22);
    quad(&mut syms, 0x5d48430);
    quad(&mut syms, 7);
    put(&mut vers, 1u16.to_le_bytes());
    let h = export
        .bytes()
        .fold(5381u32, |h, c| h.wrapping_mul(33).wrapping_add(c as u32));
    let mut hash = vec![];
    for v in [1, first, 1, 26] {
        word(&mut hash, v)
    }
    quad(&mut hash, 1 << (h % 64) | 1 << ((h >> 26) % 64));
    word(&mut hash, first);
    word(&mut hash, h | 1);
    let mut dynamic = vec![];
    let mut tag = |k: u64, v: u64| {
        quad(&mut dynamic, k);
        quad(&mut dynamic, v)
    };
    for &off in &needed {
        tag(1, off.into())
    }
    let sym = 0x340;
    let ver = sym + syms.len() as u64;
    let need = ver + vers.len() as u64;
    let gnu = (need + 16 * (needed.len() + ids.len()) as u64 + 7) & !7;
    let strtab = gnu + hash.len() as u64;
    let size = strings.bytes.len() as u64;
    let rel = (strtab + size + 7) & !7;
    let prefix = 59534;
    let relsize = prefix * 24 + rela.len() as u64;
    for (k, v) in [
        (30, 8),
        (0x6ffffffb, 0x8000001),
        (21, 0),
        (7, rel),
        (8, relsize),
        (9, 24),
        (0x6ffffff9, prefix),
        (23, rel + relsize),
        (2, plt.len() as u64),
        (3, 0x64ee158),
        (20, 7),
        (6, sym),
        (11, 24),
        (5, strtab),
        (10, size),
        (0x6ffffef5, gnu),
        (25, 0x63f36c8),
        (27, constructors.unwrap() * 8),
        (26, 0x63f36c0),
        (28, 8),
        (12, 0x63f0a00),
        (13, 0x63f0a1c),
        (0x6ffffff0, ver),
        (0x6ffffffe, need),
        (0x6fffffff, needed.len() as u64),
        (0, 0),
    ] {
        tag(k, v)
    }
    for (name, data) in [
        ("dynsym", syms),
        ("gnu.version", vers),
        ("gnu.hash", hash),
        ("dynstr", strings.bytes),
        ("rela.dyn", rela),
        ("rela.plt", plt),
        ("dynamic", dynamic),
    ] {
        fs::write(name, data).unwrap()
    }
}
