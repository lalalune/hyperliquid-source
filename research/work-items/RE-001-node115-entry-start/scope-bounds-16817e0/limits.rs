use std::io::{self, Write};

struct Count(usize);

impl Write for Count {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Ok(self.0)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    for len in [1, 2, 3, 4, 62] {
        let input = vec![0; len];
        Count(len).write_all(&input).unwrap();
        assert_eq!(
            Count(0).write_all(&input).unwrap_err().kind(),
            io::ErrorKind::WriteZero
        );
        for count in [len + 1, 99, 100, 9999, 10000, isize::MAX as usize] {
            let panic = std::panic::catch_unwind(|| Count(count).write_all(&input)).unwrap_err();
            let message = panic.downcast::<String>().unwrap();
            println!("{count} {len} {message}");
        }
    }
}
