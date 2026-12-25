//main: bb(dropc as fn(_)); bb(dropp as fn(_));
pub fn dropc(c: Box<HC>) { drop(c) } pub fn dropp(c: Box<PC>) { drop(c) }
