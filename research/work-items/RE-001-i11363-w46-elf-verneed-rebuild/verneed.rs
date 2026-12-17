// SPDX-License-Identifier: MIT
// Independent ELF64 little-endian Verneed/Vernaux serializer.
// Semantic requirements and string-layout bindings are supplied separately.
struct Version { name: &'static [u8], index: u16, flags: u16, string_offset: u32 }
struct Library { string_offset: u32, revision: u16, versions: &'static [Version] }
include!("inputs.rs");

const fn elf_hash(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    let mut i = 0;
    while i < name.len() {
        hash = (hash << 4).wrapping_add(name[i] as u32);
        let high = hash & 0xf0000000;
        hash ^= high >> 24;
        hash &= !high;
        i += 1;
    }
    hash
}
const fn put16(out: &mut [u8; SIZE], at: usize, value: u16) {
    let bytes = value.to_le_bytes();
    out[at] = bytes[0]; out[at+1] = bytes[1];
}
const fn put32(out: &mut [u8; SIZE], at: usize, value: u32) {
    let bytes = value.to_le_bytes();
    let mut i = 0;
    while i < 4 { out[at+i] = bytes[i]; i += 1; }
}
const fn serialize() -> [u8; SIZE] {
    let mut out = [0u8; SIZE];
    let mut aux = LIBRARIES.len() * 16;
    let mut i = 0;
    while i < LIBRARIES.len() {
        let lib = &LIBRARIES[i];
        let header = i * 16;
        put16(&mut out, header, lib.revision);
        put16(&mut out, header+2, lib.versions.len() as u16);
        put32(&mut out, header+4, lib.string_offset);
        put32(&mut out, header+8, (aux-header) as u32);
        put32(&mut out, header+12, if i+1 == LIBRARIES.len() { 0 } else { 16 });
        let mut j = 0;
        while j < lib.versions.len() {
            let version = &lib.versions[j];
            put32(&mut out, aux, elf_hash(version.name));
            put16(&mut out, aux+4, version.flags);
            put16(&mut out, aux+6, version.index);
            put32(&mut out, aux+8, version.string_offset);
            put32(&mut out, aux+12, if j+1 == lib.versions.len() { 0 } else { 16 });
            aux += 16;
            j += 1;
        }
        i += 1;
    }
    assert!(aux == SIZE);
    out
}
#[repr(C, align(4))]
pub struct VersionRequirementObject([u8; SIZE]);
#[used]
#[no_mangle]
#[link_section = ".rodata.node115_verneed"]
pub static NODE115_VERNEED: VersionRequirementObject = VersionRequirementObject(serialize());
