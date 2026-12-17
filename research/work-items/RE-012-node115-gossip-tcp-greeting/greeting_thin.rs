// Export function pointers so ThinLTO retains all four methods.
use net_utils::bincode_fork::{Decode, DecodeError, DecoderImpl, SliceReader};
use net_utils::gossip::{BroadcastGroup, TcpGreeting, TcpId};
use std::fmt::{Debug, Formatter, Result as FormatResult};

#[no_mangle]
pub static GROUP: fn(&BroadcastGroup, &mut Formatter<'_>) -> FormatResult = BroadcastGroup::fmt;
#[no_mangle]
pub static ID: fn(&TcpId, &mut Formatter<'_>) -> FormatResult = TcpId::fmt;
#[no_mangle]
pub static GREETING: fn(&TcpGreeting, &mut Formatter<'_>) -> FormatResult = TcpGreeting::fmt;
#[no_mangle]
pub static DECODE: fn(&mut DecoderImpl<SliceReader<'static>>) -> Result<TcpGreeting, DecodeError> =
    TcpGreeting::decode;
