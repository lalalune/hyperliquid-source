use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
#[repr(C, align(8))]
pub struct F0(pub [u8; 136]);
impl Drop for F0 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F0 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v0(b: Box<F0>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F1(pub [u8; 464]);
impl Drop for F1 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F1 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v1(b: Box<F1>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F2(pub [u8; 480]);
impl Drop for F2 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F2 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v2(b: Box<F2>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F3(pub [u8; 488]);
impl Drop for F3 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F3 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v3(b: Box<F3>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F4(pub [u8; 512]);
impl Drop for F4 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F4 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v4(b: Box<F4>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F5(pub [u8; 552]);
impl Drop for F5 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F5 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v5(b: Box<F5>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F6(pub [u8; 568]);
impl Drop for F6 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F6 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v6(b: Box<F6>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F7(pub [u8; 576]);
impl Drop for F7 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F7 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v7(b: Box<F7>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F8(pub [u8; 584]);
impl Drop for F8 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F8 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v8(b: Box<F8>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F9(pub [u8; 760]);
impl Drop for F9 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F9 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v9(b: Box<F9>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F10(pub [u8; 968]);
impl Drop for F10 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F10 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v10(b: Box<F10>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(8))]
pub struct F11(pub [u8; 1944]);
impl Drop for F11 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F11 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v11(b: Box<F11>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(16))]
pub struct F12(pub [u8; 2208]);
impl Drop for F12 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F12 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v12(b: Box<F12>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
#[repr(C, align(16))]
pub struct F13(pub [u8; 2224]);
impl Drop for F13 { #[inline(never)] fn drop(&mut self) { unsafe { core::ptr::write_volatile(&mut self.0[0], 1) } } }
impl Future for F13 { type Output = u8; #[inline(never)] fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> { Poll::Ready(self.0[1]) } }
#[inline(never)] pub fn v13(b: Box<F13>) -> Pin<Box<dyn Future<Output = u8> + Send>> { Box::into_pin(b) }
