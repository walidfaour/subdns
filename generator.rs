//! Lazy mixed-radix DNS label generator. Memory use is independent of range size.
const LETTERS:&[u8]=b"abcdefghijklmnopqrstuvwxyz";
const DIGITS:&[u8]=b"0123456789";
const ALNUM:&[u8]=b"abcdefghijklmnopqrstuvwxyz0123456789";
const ALNUM_HYPHEN:&[u8]=b"abcdefghijklmnopqrstuvwxyz0123456789-";

pub fn charset(kind:&str,custom:Option<&str>)->Result<Vec<u8>,String> {
    let source:Vec<u8>=match kind {
        "alpha"|"letters"=>LETTERS.to_vec(),
        "numeric"|"digits"=>DIGITS.to_vec(),
        "alnum"|"alphanumeric"=>ALNUM.to_vec(),
        "alnum-hyphen"=>ALNUM_HYPHEN.to_vec(),
        "custom"=>custom.ok_or("--characters is required for custom charset")?
            .to_ascii_lowercase().into_bytes(),
        _=>return Err("charset must be alpha, numeric, alnum, alnum-hyphen or custom".into()),
    };
    if source.is_empty(){return Err("character set is empty".into());}
    let mut out=Vec::new();
    for byte in source {
        if !byte.is_ascii_lowercase() && !byte.is_ascii_digit() && byte!=b'-' {
            return Err("character set can contain ASCII letters, digits and hyphen only".into());
        }
        if !out.contains(&byte){out.push(byte);}
    }
    Ok(out)
}

#[derive(Debug)]
struct Variant {positions:Vec<Vec<u8>>, count:u64}
#[derive(Debug)]
pub struct Generator {variants:Vec<Variant>,total:u64}

impl Generator {
    fn from_variants(sets:Vec<Vec<Vec<u8>>>)->Result<Self,String> {
        let mut variants=Vec::new();
        let mut total=0u128;
        for positions in sets {
            if positions.is_empty() || positions.len()>63 {return Err("label length must be 1..63".into());}
            if positions.iter().any(Vec::is_empty) {continue;}
            let mut count=1u128;
            for p in &positions {count=count.checked_mul(p.len() as u128).ok_or("range too large")?;}
            total=total.checked_add(count).ok_or("range too large")?;
            if total>=u64::MAX as u128 {return Err("range is too large for a single run".into());}
            variants.push(Variant{positions,count:count as u64});
        }
        if total==0 {return Err("no valid hostnames can be generated".into());}
        Ok(Self{variants,total:total as u64})
    }
    pub fn exhaustive(chars:Vec<u8>,min:usize,max:usize)->Result<Self,String> {
        if min==0 || min>max || max>63 {return Err("length range must be 1..63".into());}
        let mut sets=Vec::new();
        for length in min..=max {
            let mut positions=vec![chars.clone();length];
            for i in [0,length-1] {
                positions[i].retain(|c|*c!=b'-');
            }
            sets.push(positions);
        }
        Self::from_variants(sets)
    }
    pub fn pattern(pattern:&str,custom:Option<&str>)->Result<Self,String> {
        let custom=custom.map(|s|charset("custom",Some(s))).transpose()?;
        let mut positions=Vec::new();
        let mut bytes=pattern.bytes();
        while let Some(byte)=bytes.next() {
            let options=if byte==b'?' {
                let token=bytes.next().ok_or("pattern ends with ?")?;
                match token {
                    b'a'=>LETTERS.to_vec(),b'd'=>DIGITS.to_vec(),b'x'=>ALNUM.to_vec(),
                    b'h'=>ALNUM_HYPHEN.to_vec(),
                    b'c'=>custom.clone().ok_or("?c requires --characters")?,
                    _=>return Err(format!("unknown pattern token ?{}",token as char)),
                }
            } else if byte.is_ascii_alphanumeric() || byte==b'-' {
                vec![byte.to_ascii_lowercase()]
            } else {return Err("pattern contains invalid characters".into());};
            positions.push(options);
        }
        if !positions.is_empty() {
            positions[0].retain(|c|*c!=b'-');
            let last=positions.len()-1;
            positions[last].retain(|c|*c!=b'-');
        }
        Self::from_variants(vec![positions])
    }
    pub fn total(&self)->u64 {self.total}
    pub fn max_label_len(&self)->usize {
        self.variants.iter().map(|v|v.positions.len()).max().unwrap_or(0)
    }
    pub fn label_into(&self,mut index:u64,out:&mut String) {
        out.clear();
        let variant=self.variants.iter().find(|v|{
            if index<v.count {true} else {index-=v.count;false}
        }).expect("validated index");
        let length=variant.positions.len();
        let mut bytes=[0u8;63];
        for p in (0..length).rev() {
            let radix=variant.positions[p].len() as u64;
            bytes[p]=variant.positions[p][(index%radix) as usize];
            index/=radix;
        }
        out.push_str(std::str::from_utf8(&bytes[..length]).expect("ASCII alphabet"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn all_digits() {
        let g=Generator::exhaustive(charset("numeric",None).unwrap(),1,2).unwrap();
        assert_eq!(g.total(),110);
        let mut s=String::new();
        for (i,expected) in [(0,"0"),(9,"9"),(10,"00"),(19,"09"),(109,"99")] {
            g.label_into(i,&mut s);assert_eq!(s,expected);
        }
    }
    #[test] fn pattern_and_hyphen() {
        let g=Generator::pattern("api-?d?d",None).unwrap();
        assert_eq!(g.total(),100);
        let mut s=String::new();g.label_into(42,&mut s);assert_eq!(s,"api-42");
        let h=Generator::exhaustive(charset("custom",Some("a-")).unwrap(),1,3).unwrap();
        assert_eq!(h.total(),4); // a, aa, aaa, a-a
        h.label_into(3,&mut s);assert_eq!(s,"a-a");
        assert!(Generator::pattern("-?x",None).is_err());
    }
    #[test] fn ranges_and_custom() {
        let g=Generator::exhaustive(charset("alnum",None).unwrap(),8,8).unwrap();
        assert_eq!(g.total(),36u64.pow(8));
        assert!(Generator::pattern("?c",None).is_err());
        assert_eq!(charset("custom",Some("Aaa1-")).unwrap(),b"a1-");
    }
}
