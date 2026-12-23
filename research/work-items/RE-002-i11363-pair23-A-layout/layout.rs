// MIT. A conditional ELF64 PIE layout for node #115. The capture is never opened.
// Input facts are the section sequence, sizes/alignments and loader policy.
// No VA, file offset, serialized header or captured instruction is input.
use std::{
    env,
    io::{self, Write},
};
const PAGE: u64 = 4096;
const PHNUM: u64 = 12;
const PHOFF: u64 = 64;
const PHSIZE: u64 = PHNUM * 56;
const IMPORT_STUBS: u64 = 278;
const DYNSYMS: u64 = 510;
const PROVIDERS: u64 = 7;
const VERSIONS: u64 = 53;
const INTERP: &str = "/lib64/ld-linux-x86-64.so.2";
const NOBITS: u32 = 8;

#[derive(Clone, Copy, Default)]
struct Section {
    name: &'static str,
    kind: u32,
    flags: u64,
    size: u64,
    align: u64,
    entsize: u64,
    link: u32,
    info: u32,
    pos: u64,
    va: u64,
    name_index: u32,
}
impl Section {
    fn end(self) -> u64 {
        self.va + self.size
    }
    fn stop(self) -> u64 {
        self.pos + self.size
    }
    fn header(self, b: &mut Vec<u8>) {
        b.extend(self.name_index.to_le_bytes());
        b.extend(self.kind.to_le_bytes());
        for x in [self.flags, self.va, self.pos, self.size] {
            quad(b, x);
        }
        b.extend(self.link.to_le_bytes());
        b.extend(self.info.to_le_bytes());
        quad(b, self.align);
        quad(b, self.entsize);
    }
}
fn sec(name: &'static str, kind: u32, flags: u64, size: u64, align: u64) -> Section {
    Section {
        name,
        kind,
        flags,
        size,
        align,
        ..Default::default()
    }
}
fn quad(b: &mut Vec<u8>, x: u64) {
    b.extend(x.to_le_bytes())
}
fn align(x: u64, n: u64) -> u64 {
    (x + n - 1) & !(n - 1)
}
fn write_range(name: &str, pos: u64, b: &[u8]) {
    let mut out = io::stdout().lock();
    writeln!(out, "{name} {pos} {}", b.len()).unwrap();
    out.write_all(b).unwrap();
}
fn main() {
    let mode = env::args().nth(1).unwrap_or_default();
    let mut s = vec![
        Section::default(),
        sec(".interp", 1, 2, INTERP.len() as u64 + 1, 1),
        sec(".note.ABI-tag", 7, 2, 32, 4),
        sec(".note.gnu.build-id", 7, 2, 36, 4),
        sec(".dynsym", 11, 2, DYNSYMS * 24, 8),
        sec(".gnu.version", 0x6fffffff, 2, DYNSYMS * 2, 2),
        sec(
            ".gnu.version_r",
            0x6ffffffe,
            2,
            (PROVIDERS + VERSIONS) * 16,
            4,
        ),
        sec(".gnu.hash", 0x6ffffff6, 2, 32, 8),
        sec(".dynstr", 3, 2, 12533, 1),
        sec(".rela.dyn", 4, 2, (59534 + 1189) * 24, 8),
        sec(".rela.plt", 4, 0x42, IMPORT_STUBS * 24, 8),
        sec(".gcc_except_table", 1, 2, 2900276, 4),
        sec(".rodata", 1, 0x32, 7792192, 128),
        sec(".eh_frame_hdr", 1, 2, 1082516, 4),
        sec(".eh_frame", 1, 2, 7803772, 8),
        sec(".text", 1, 6, 83719936, 256),
        sec(".init", 1, 6, 27, 4),
        sec(".fini", 1, 6, 13, 4),
        sec(".plt", 1, 6, (IMPORT_STUBS + 1) * 16, 16),
        sec(".tdata", 1, 0x403, 2848, 8),
        sec(".tbss", NOBITS, 0x403, 1632, 16),
        sec(".fini_array", 15, 3, 8, 8),
        sec(".init_array", 14, 0x200003, 168 * 8, 8),
        sec(".data.rel.ro", 1, 3, 964136, 32),
        sec(".dynamic", 6, 3, 33 * 16, 8),
        sec(".got", 1, 3, 7584 * 8, 8),
        sec(".got.plt", 1, 3, (IMPORT_STUBS + 3) * 8, 8),
        sec(".relro_padding", NOBITS, 3, 0, 1),
        sec(".tm_clone_table", 1, 3, 0, 8),
        sec(".data", 1, 3, 66536, 32),
        sec(".bss", NOBITS, 3, 2263780, 64),
        sec(".comment", 1, 0x30, 209, 1),
        sec(".shstrtab", 3, 0, 0, 1),
    ];
    if mode == "swap" {
        s.swap(11, 12);
    }
    if mode == "align" {
        s[15].align = 16;
    }
    if mode == "file_tls" {
        s[20].kind = 1;
    }
    for (i, entry, link, info) in [
        (4, 24, 8, 1),
        (5, 2, 4, 0),
        (6, 0, 8, PROVIDERS as u32),
        (7, 0, 4, 0),
        (9, 24, 4, 0),
        (10, 24, 4, 26),
        (21, 8, 0, 0),
        (24, 16, 8, 0),
        (31, 1, 0, 0),
    ] {
        s[i].entsize = entry;
        s[i].link = link;
        s[i].info = info;
    }
    let mut names = vec![0];
    let mut pos = PHOFF + PHSIZE;
    let mut bias = 0;
    for item in &mut s[1..] {
        item.name_index = names.len() as u32;
        names.extend(item.name.bytes());
        names.push(0);
        if item.name == ".shstrtab" {
            item.size = names.len() as u64;
        }
        if matches!(item.name, ".text" | ".tdata" | ".tm_clone_table") {
            bias += PAGE;
        }
        if item.kind != NOBITS {
            let next = align(pos, item.align);
            if next > pos {
                write_range("pad", pos, &vec![0; (next - pos) as usize]);
            }
            pos = next;
        }
        item.pos = pos;
        if item.flags & 2 != 0 {
            item.va = align(pos + bias, item.align);
        }
        if item.name == ".relro_padding" {
            item.size = align(item.va, PAGE) - item.va;
        }
        if item.kind != NOBITS {
            pos += item.size;
        }
    }
    let shoff = align(pos, 8);
    if shoff > pos {
        write_range("pad", pos, &vec![0; (shoff - pos) as usize]);
    }
    let mut ehdr = b"\x7fELF".to_vec();
    ehdr.extend([2, 1, 1]);
    ehdr.resize(16, 0);
    for x in [3u16, 62] {
        ehdr.extend(x.to_le_bytes());
    }
    ehdr.extend(1u32.to_le_bytes());
    for x in [s[15].va, PHOFF, shoff] {
        quad(&mut ehdr, x);
    }
    ehdr.extend(0u32.to_le_bytes());
    let count = s.len() as u16;
    for x in [64, 56, PHNUM as u16, 64, count, count - 1] {
        ehdr.extend(x.to_le_bytes());
    }
    write_range("ELF", 0, &ehdr);
    let mut ph = vec![];
    let mut segment = |kind: u32, flags: u32, off: u64, va: u64, file: u64, mem: u64, a: u64| {
        ph.extend(kind.to_le_bytes());
        ph.extend(flags.to_le_bytes());
        for x in [off, va, va, file, mem, a] {
            quad(&mut ph, x);
        }
    };
    segment(6, 4, PHOFF, PHOFF, PHSIZE, PHSIZE, 8);
    segment(3, 4, s[1].pos, s[1].va, s[1].size, s[1].size, 1);
    segment(1, 4, 0, 0, s[14].stop(), s[14].end(), PAGE);
    // Segment type, flags, first section, last file section, last memory section, alignment.
    for (kind, flags, first, last, mem, a) in [
        (1, 5, 15, 18, 18, PAGE),
        (1, 6, 19, 26, 27, PAGE),
        (1, 6, 28, 29, 30, PAGE),
        (7, 4, 19, 19, 20, 16),
        (2, 6, 24, 24, 24, 8),
        (0x6474e552, 4, 19, 26, 27, 1),
        (0x6474e550, 4, 13, 13, 13, 4),
    ] {
        let begin = s[first];
        segment(
            kind,
            flags,
            begin.pos,
            begin.va,
            s[last].stop() - begin.pos,
            s[mem].end() - begin.va,
            a,
        );
    }
    segment(0x6474e551, 6, 0, 0, 0, 0, 0);
    segment(
        4,
        4,
        s[2].pos,
        s[2].va,
        s[3].stop() - s[2].pos,
        s[3].end() - s[2].va,
        4,
    );
    assert_eq!(ph.len() as u64, PHSIZE);
    write_range("PHDR", PHOFF, &ph);
    let mut sh = vec![];
    for item in &s {
        item.header(&mut sh);
    }
    write_range("SHDR", shoff, &sh);
    write_range(".shstrtab", s[32].pos, &names);
    let mut interp = INTERP.as_bytes().to_vec();
    interp.push(0);
    write_range(".interp", s[1].pos, &interp);
    for (idx, kind, len) in [(2, 1u32, 16), (3, 3, 20)] {
        let mut note = vec![];
        for x in [4, len, kind] {
            note.extend(x.to_le_bytes());
        }
        note.extend(b"GNU\0");
        if kind == 1 {
            for v in [0u32, 3, 2, 0] {
                note.extend(v.to_le_bytes());
            }
        }
        write_range(s[idx].name, s[idx].pos, &note);
    }
    // Initial PLT slots point to the second instruction of each 16-byte stub.
    let mut slots = vec![];
    for x in [s[24].va, 0, 0] {
        quad(&mut slots, x);
    }
    for i in 1..=IMPORT_STUBS {
        quad(
            &mut slots,
            s[18].va + i * 16 + if mode == "plt" { 5 } else { 6 },
        );
    }
    write_range(".got.plt", s[26].pos, &slots);
}
