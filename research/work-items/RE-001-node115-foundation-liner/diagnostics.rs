use std::{io, process::Child};

pub fn child_error(child: &&Child, error: io::Error) -> ! {
    panic!("{:?}: {error}", *child)
}
pub fn command_error(command: &&String, args: &&Vec<String>, error: io::Error) -> ! {
    panic!("{}, {:?}: {error}", *command, *args)
}
#[inline(never)]
pub fn roots() {
    std::hint::black_box(Liner::new as fn(String) -> Liner);
    use std::io::Write;
    std::hint::black_box(BufWriter::<File>::flush as fn(&mut BufWriter<File>) -> io::Result<()>);
    std::hint::black_box(std::ptr::drop_in_place::<Option<BufWriter<File>>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<io::Error> as *const ());
    std::hint::black_box((
        Liner::writer as fn(&mut Liner) -> &mut BufWriter<File>,
        child_error as fn(&&Child, io::Error) -> !,
        command_error as fn(&&String, &&Vec<String>, io::Error) -> !,
    ));
}
