use super::*;
/// `a`, `b` and `c` are the supplied value under three collateral fractions.
/// `plain` is supplied value in reserves that carry no fraction.
#[derive(Clone,Copy,Debug,Default,PartialEq)]
#[repr(C)]
pub struct Summary{pub borrowed:Usd,pub supplied:Usd,pub a:Usd,pub b:Usd,pub c:Usd,pub plain:Usd}
/// 0x2bbc750 and its copy 0x5494720.
#[inline(never)]
fn summary(m:&L1Map<u64,Position>,reserves:&L1Map<u64,Reserve>,meta:&Meta,skip:Option<u64>)->Result<Summary,Error>{
    let mut plain=Usd(0);
    let mut c=Usd(0);
    let mut b=Usd(0);
    let mut a=Usd(0);
    let mut borrowed=Usd(0);
    let mut supplied=Usd(0);
    for (&token,p) in m.iter(){
        let r=find(reserves,token)?;
        for i in 0..2usize{
            let k=[SideKind::Supply,SideKind::Borrow][i];
            let w=r.wei(k,p)?;
            let v=r.value(w,token,matches!(k,SideKind::Borrow),meta)?;
            let slot=match k{
                SideKind::Supply=>if r.ltv.is_some(){&mut supplied}else{plain+=v;continue},
                SideKind::Borrow=>&mut borrowed,
            };
            *slot+=v;
        }
        let ltv=if Some(token)==skip{None}else{r.ltv};
        if let Some(ltv)=ltv{
            let hard=a3(ltv);
            let x=scaled(r,p,token,ltv,meta)?;
            let mid=a2(ltv);
            a+=x;
            b+=scaled(r,p,token,mid,meta)?;
            c+=scaled(r,p,token,hard,meta)?;
        }
    }
    Ok(Summary{borrowed,supplied,a,b,c,plain})
}
#[no_mangle]
pub fn one(m:&L1Map<u64,Position>,r:&L1Map<u64,Reserve>,meta:&Meta,skip:Option<u64>)->Result<Summary,Error>{summary(m,r,meta,skip)}
#[no_mangle]
pub fn two(m:&L1Map<u64,Position>,r:&L1Map<u64,Reserve>,meta:&Meta)->Result<Summary,Error>{summary(m,r,meta,None)}
impl Position{
    #[inline] fn of(&self,k:SideKind)->u64{match k{SideKind::Borrow=>self.borrow.shares,SideKind::Supply=>self.supply.shares}}
}
impl Reserve{
    #[inline] fn side(&self,k:SideKind)->&Side{match k{SideKind::Borrow=>&self.borrow,SideKind::Supply=>&self.supply}}
    #[inline] fn wei(&self,k:SideKind,p:&Position)->Result<u64,Error>{mul_div(p.of(k),self.side(k).index,SCALE,k==SideKind::Borrow)}
    fn value(&self,w:u64,token:u64,up:bool,meta:&Meta)->Result<Usd,Error>{value(w,token,self.price,up,meta).ok_or(Error::Value)}
}
fn find(r:&L1Map<u64,Reserve>,t:u64)->Result<&Reserve,Error>{r.get(&t).ok_or(Error::Missing)}
/// Supplied amount after a fraction, valued at the reserve price and rounded down.
fn scaled(r:&Reserve,p:&Position,token:u64,f:u64,meta:&Meta)->Result<Usd,Error>{r.value(fraction(r.supply.down(p.supply.shares)?,f)?,token,false,meta)}
