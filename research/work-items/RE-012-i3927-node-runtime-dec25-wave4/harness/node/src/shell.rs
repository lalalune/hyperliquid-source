//! Layout stand-in of the shell command future, 0xa8 bytes: the command, 0x80 bytes of saved locals, the state.
//! The loops only give `poll` and `drop` the size that keeps them out of line, as in #115.
use std::future::Future;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::pin::Pin;
use std::task::{Context, Poll};

#[repr(C)]
pub struct Command {
    pub text: String,
    pub mode: u8,
}
struct Saved([MaybeUninit<u64>; 16]);
#[repr(C)]
pub struct Shell {
    command: ManuallyDrop<Command>,
    saved: Saved,
    state: u8,
}
unsafe extern "Rust" {
    fn shell_poll(s: &mut Shell, cx: &mut Context<'_>) -> Poll<anyhow::Result<()>>;
    fn shell_drop(s: &mut Saved);
}
#[inline]
pub fn shell(command: Command) -> Shell {
    Shell { command: ManuallyDrop::new(command), saved: Saved([const { MaybeUninit::uninit() }; 16]), state: 0 }
}
impl Future for Shell {
    type Output = anyhow::Result<()>;
    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        println!("{} {}", self.command.text, self.state);
        for part in self.command.text.split('_') {
            println!("{part} {}", part.len());
            eprintln!("{part} {}", self.command.mode);
        }
        assert!(self.state < 4, "{}", self.state);
        unsafe { shell_poll(&mut self, cx) }
    }
}
impl Drop for Shell {
    #[inline]
    fn drop(&mut self) {
        let at = self as *mut Shell as usize;
        println!("{at}");
        for k in 0..at {
            println!("{k} {}", at - k);
            eprintln!("{k} {}", at / (k + 1));
        }
        unsafe {
            shell_drop(&mut self.saved);
            ManuallyDrop::drop(&mut self.command);
        }
    }
}
