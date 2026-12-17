#[derive(Clone, Copy)]
pub enum Role {
    Locker,
    Finalizer,
}
impl core::fmt::Display for Role {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Role::Locker => "Locker",
            Role::Finalizer => "Finalizer",
        })
    }
}
