"""Combine MIT comparison harnesses, replacing the wave 5 scalar stubs."""
from pathlib import Path
import sys

base = Path('research/work-items')
wave = base / 'RE-005-node115-serialization-codec-wave5/harness'
scalar = base / 'RE-005-node115-serialization-newtype-u8x32-decode/harness/bincode-fork/src'
lib = (wave / 'lib_decode.rs').read_text()
de = (scalar / 'de.rs').read_text()
constants = (scalar / 'lib.rs').read_text().split('#[derive')[0].split('pub use enc::*;')[1]
for ty in ('u32', 'u64', 'usize'):
    start = f'impl Decode for {ty} {{'
    chunk = de.split(start)[1].split('\n}')[0]
    chunk = chunk.replace('<R: Reader>(decoder: &mut DecoderImpl<R, Configuration>)',
                          '<D: Decoder>(decoder: &mut D)')
    chunk = chunk.replace('&mut decoder.reader', 'decoder.reader()').replace('decoder.reader.', 'decoder.reader().')
    lib = lib.split(start)[0] + start + chunk + '\n}' + lib.split(start)[1].split('\n}',1)[1]
lib += constants + '\npub enum Endian { Little, Big }\n'
lib += de[de.index('#[cold]'):de.index('pub trait Decode')]
start = lib.index('pub fn decode_vec_fn')
end = lib.index('\n}',start)
lib = lib[:start] + """
pub fn decode_vec_fn<D: Decoder>(
    decoder: &mut D, _f: fn(&mut D) -> Result<u8, DecodeError>
) -> Result<Vec<u8>, DecodeError> {
    let len = decode_slice_len(decoder)?;
    decoder.claim_bytes_read(len)?;
    let mut v = vec![0; len];
    decoder.reader().read(&mut v)?;
    Ok(v)
""" + lib[end:]
Path(sys.argv[1]).write_text(lib)
