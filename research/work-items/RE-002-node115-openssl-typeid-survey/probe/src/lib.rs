use std::any::TypeId;
#[unsafe(no_mangle)]
pub fn errorstack_type() -> TypeId { TypeId::of::<openssl::error::ErrorStack>() }
#[unsafe(no_mangle)]
pub fn ssl_type() -> TypeId { TypeId::of::<openssl::ssl::Error>() }
#[unsafe(no_mangle)]
pub fn io_type() -> TypeId { TypeId::of::<std::io::Error>() }
