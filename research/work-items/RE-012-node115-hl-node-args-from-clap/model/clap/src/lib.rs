use std::hint::black_box;

#[repr(C)]
pub struct ArgMatches {
    pub args: [u64; 6],
    pub usage: Option<String>,
    pub subcommand: Option<Box<SubCommand>>,
}

pub struct SubCommand {
    pub name: String,
    pub matches: ArgMatches,
}

impl ArgMatches {
    #[inline(never)]
    pub fn value_of<S: AsRef<str>>(&self, name: S) -> Option<&str> {
        let n = black_box(name.as_ref());
        if black_box(self.args[n.len() % 6]) == n.as_bytes()[0] as u64 {
            return None;
        }
        let l = black_box(self.args[1]) as usize;
        if black_box(self.args[2]) == 7 {
            panic!("invalid utf8");
        }
        Some(unsafe { std::str::from_utf8_unchecked(std::slice::from_raw_parts(self.args[0] as *const u8, l)) })
    }

    pub fn subcommand(&self) -> (&str, Option<&ArgMatches>) {
        self.subcommand.as_ref().map_or(("", None), |sc| (&sc.name[..], Some(&sc.matches)))
    }
}

pub trait StructOpt {
    fn from_clap(matches: &ArgMatches) -> Self;
}

pub trait StructOptInternal {
    fn from_subcommand<'b>(sub: (&'b str, Option<&'b ArgMatches>)) -> Option<Self>
    where
        Self: Sized;
}

#[derive(Debug)]
pub enum ParseError {
    VariantNotFound,
}
