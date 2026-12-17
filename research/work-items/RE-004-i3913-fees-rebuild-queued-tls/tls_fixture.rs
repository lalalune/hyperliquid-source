// MIT. Link-only TLS extent fixture, not a recovered global TLS layout.
#![no_std]
#![feature(thread_local)]
use core::mem::MaybeUninit;
#[repr(C, align(4))]
pub struct Span([MaybeUninit<u8>; 0x498]);
#[thread_local]
#[no_mangle]
pub static mut QUEUED_TLS: Span = Span([MaybeUninit::uninit(); 0x498]);
