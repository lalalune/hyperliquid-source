#![forbid(unsafe_code)]
use bincode_fork::*;
pub fn dec_u8(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<u8, DecodeError> { u8::decode(d) }
pub fn dec_u32(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<u32, DecodeError> { u32::decode(d) }
pub fn dec_u64(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<u64, DecodeError> { u64::decode(d) }
pub fn dec_usize(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<usize, DecodeError> { usize::decode(d) }
pub fn dec_u8_20(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<[u8; 20], DecodeError> { decode_u8_array::<20, _>(d) }
pub fn dec_u8_32(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<[u8; 32], DecodeError> { decode_u8_array::<32, _>(d) }
pub fn dec_u8_2048(d: &mut DecoderImpl<SliceReader<'_>, Configuration>) -> Result<[u8; 2048], DecodeError> { decode_u8_array::<2048, _>(d) }
pub fn enc_sw_u8_20(a: &[u8; 20], e: &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> { encode_u8_array(a, e) }
pub fn enc_sw_u8_32(a: &[u8; 32], e: &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> { encode_u8_array(a, e) }
pub fn enc_swref_u8_32(a: &[u8; 32], e: &mut EncoderImpl<&mut SizeWriter, Configuration>) -> Result<(), EncodeError> { encode_u8_array(a, e) }
pub fn enc_sw_u32(v: &u32, e: &mut EncoderImpl<SizeWriter, Configuration>) -> Result<(), EncodeError> { v.encode(e) }
pub fn enc_swref_u32(v: &u32, e: &mut EncoderImpl<&mut SizeWriter, Configuration>) -> Result<(), EncodeError> { v.encode(e) }
pub fn enc_vec_u8_20(a: &[u8; 20], e: &mut EncoderImpl<VecWriter, Configuration>) -> Result<(), EncodeError> { encode_u8_array(a, e) }
pub fn enc_vec_u8_32(a: &[u8; 32], e: &mut EncoderImpl<VecWriter, Configuration>) -> Result<(), EncodeError> { encode_u8_array(a, e) }
pub fn poly_vec_u64(v: &mut Vec<u64>, n: usize) { v.reserve(n); }
pub fn poly_vec_u8(v: &mut Vec<u8>, s: &[u8]) { v.extend_from_slice(s); }
pub fn poly_vec_32(v: &mut Vec<[u8; 32]>, n: usize) { v.reserve(n); }
