use std::{
    io::{Read,Write},
    net::{Ipv4Addr,Ipv6Addr,SocketAddr,TcpStream},
    sync::atomic::{AtomicU64,Ordering},
    time::{Duration,Instant},
};

// Underscore labels such as _dmarc or _sip._tcp are valid DNS owner names and
// common in wordlists; generated labels still use only the chosen alphabet.
pub fn valid_labels(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.split('.').all(|part| {
        !part.is_empty() && part.len() <= 63 &&
        !part.starts_with('-') && !part.ends_with('-') &&
        part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    })
}

// Query IDs must not be predictable: with sequential IDs from the source port
// an off-path sender needs to guess almost nothing to forge an answer. The
// state is seeded once from the kernel and mixed with SplitMix64.
static RANDOM_STATE:AtomicU64=AtomicU64::new(0);
#[cfg(windows)]
#[link(name="bcrypt")]
extern "system" {
    fn BCryptGenRandom(algorithm:*mut std::ffi::c_void,buffer:*mut u8,
        length:u32,flags:u32)->i32;
}
fn entropy()->u64 {
    let mut bytes=[0u8;8];
    #[cfg(windows)] {
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG; a null algorithm handle is required.
        let status=unsafe{BCryptGenRandom(std::ptr::null_mut(),bytes.as_mut_ptr(),8,2)};
        assert_eq!(status,0,"Windows system random generator failed");
    }
    #[cfg(not(windows))] {
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file|file.read_exact(&mut bytes))
            .expect("system random generator unavailable");
    }
    u64::from_ne_bytes(bytes)
}
pub fn random_u64()->u64 {
    if RANDOM_STATE.load(Ordering::Relaxed)==0 {
        let _=RANDOM_STATE.compare_exchange(0,entropy()|1,Ordering::Relaxed,Ordering::Relaxed);
    }
    let mut z=RANDOM_STATE.fetch_add(0x9e3779b97f4a7c15,Ordering::Relaxed)
        .wrapping_add(0x9e3779b97f4a7c15);
    z=(z^(z>>30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z=(z^(z>>27)).wrapping_mul(0x94d049bb133111eb);
    z^(z>>31)
}
pub fn random_id()->u16 {(random_u64()>>48) as u16}
/// Per-socket ID source: seeded from the shared generator, then local.
pub struct IdGen(u64);
impl IdGen {
    pub fn new()->Self {Self(random_u64())}
    pub fn next(&mut self)->u16 {
        self.0=self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z=self.0;
        z=(z^(z>>30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z=(z^(z>>27)).wrapping_mul(0x94d049bb133111eb);
        ((z^(z>>31))>>48) as u16
    }
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
    for part in name.split('.') {
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.push(0);
}

pub fn query_into(name: &str, id: u16, out:&mut Vec<u8>) {
    out.clear();out.resize(12,0);
    out[0..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    encode_name(name, out);
    out.extend_from_slice(&[0, 1, 0, 1]); // A, IN
}
pub fn query(name: &str, id: u16) -> Vec<u8> {
    let mut out=Vec::with_capacity(12+name.len()+6);
    query_into(name,id,&mut out);
    out
}

fn rd16(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]))
}
// A label may legally contain '.' or '\' bytes. Escape them, as in DNS
// presentation format, so the one label "www.example.test" can never compare
// equal to the three-label name www.example.test.
fn push_label(out:&mut Vec<u8>,label:&[u8]) {
    for &byte in label {
        if byte==b'.' || byte==b'\\' {out.push(b'\\');}
        out.push(byte);
    }
}
fn name(b: &[u8], mut p: usize) -> Option<(String, usize)> {
    let mut result = Vec::new();
    let mut resume = None;
    let mut jumps = 0;
    let mut labels = 0;
    loop {
        let len = *b.get(p)?;
        if len & 0xc0 == 0xc0 {
            let next = *b.get(p+1)? as usize;
            if resume.is_none() { resume = Some(p+2); }
            p = (((len & 0x3f) as usize) << 8) | next;
            jumps += 1;
            if jumps > 32 { return None; }
        } else if len == 0 {
            let s = String::from_utf8(result).ok()?;
            return Some((s, resume.unwrap_or(p+1)));
        } else if len <= 63 {
            if labels > 0 { result.push(b'.'); }
            labels += 1;
            let start = p+1;
            let end = start.checked_add(len as usize)?;
            push_label(&mut result, b.get(start..end)?);
            if result.len() > 253 {return None;}
            p = end;
        } else {return None;}
    }
}

// Negative replies dominate exhaustive scans. Decode their SOA names into a
// stack buffer so each NXDOMAIN does not allocate three temporary Strings.
fn name_into_bytes(b:&[u8],mut p:usize,out:&mut [u8;253])->Option<(usize,usize)> {
    let mut used=0;
    let mut labels=0;
    let mut resume=None;
    let mut jumps=0;
    loop {
        let len=*b.get(p)?;
        if len&0xc0==0xc0 {
            let next=*b.get(p+1)? as usize;
            if resume.is_none() {resume=Some(p+2);}
            p=(((len&0x3f) as usize)<<8)|next;
            jumps+=1;
            if jumps>32 {return None;}
        } else if len==0 {
            return Some((used,resume.unwrap_or(p+1)));
        } else if len<=63 {
            let start=p+1;
            let end=start.checked_add(len as usize)?;
            let label=b.get(start..end)?;
            let escaped=label.iter().filter(|&&c|c==b'.' || c==b'\\').count();
            let needed=used+usize::from(labels>0)+label.len()+escaped;
            if needed>out.len() {return None;}
            if labels>0 {out[used]=b'.';used+=1;}
            labels+=1;
            for &byte in label {
                if byte==b'.' || byte==b'\\' {out[used]=b'\\';used+=1;}
                out[used]=byte;used+=1;
            }
            p=end;
        } else {return None;}
    }
}

fn question_end(b:&[u8],expected:&str)->Option<usize> {
    let compressed=|| {
        let (question,end)=name(b,12)?;
        question.eq_ignore_ascii_case(expected).then_some(end)
    };
    let mut p=12;
    for label in expected.split('.') {
        let len=*b.get(p)?;
        if len & 0xc0 == 0xc0 {return compressed();}
        if len as usize!=label.len() {return None;}
        let start=p.checked_add(1)?;
        let end=start.checked_add(len as usize)?;
        if !b.get(start..end)?.eq_ignore_ascii_case(label.as_bytes()) {return None;}
        p=end;
    }
    let end=*b.get(p)?;
    if end & 0xc0 == 0xc0 {return compressed();}
    (end==0).then_some(p+1)
}

// Truncated means the server set TC: the answer did not fit in UDP. It says
// nothing about existence (rate limiters send empty TC replies for absent
// names too), so callers must ask again over TCP.
#[derive(Debug, PartialEq)]
pub enum Outcome { Positive(Vec<String>), NxDomain, NoData, Error(u8), Truncated }

fn negative_has_soa(b:&[u8],mut p:usize,authorities:u16,expected_name:&str)->Option<bool> {
    let mut found=false;
    let mut name_buffer=[0u8;253];
    let expected=expected_name.as_bytes();
    for _ in 0..authorities {
        let (owner_len,next)=name_into_bytes(b,p,&mut name_buffer)?;
        p=next;
        let typ=rd16(b,p)?;
        let class=rd16(b,p+2)?;
        let len=rd16(b,p+8)? as usize;
        p=p.checked_add(10)?;
        let end=p.checked_add(len)?;
        b.get(p..end)?;
        let owner=&name_buffer[..owner_len];
        // The root SOA (empty owner) proves a missing TLD, e.g. for *.invalid.
        if typ==6 && class==1 &&
            (owner.is_empty() || owner.eq_ignore_ascii_case(expected) ||
             expected.len()>owner.len() &&
             expected[expected.len()-owner.len()-1]==b'.' &&
             expected[expected.len()-owner.len()..].eq_ignore_ascii_case(owner)) {
            let (_,m_end)=name_into_bytes(b,p,&mut name_buffer)?;
            let (_,r_end)=name_into_bytes(b,m_end,&mut name_buffer)?;
            if r_end.checked_add(20)?==end {found=true;}
        }
        p=end;
    }
    Some(found)
}

fn exact_referral_ns(b:&[u8],mut p:usize,authorities:u16,expected_name:&str)
    ->Option<Vec<String>> {
    let mut servers=Vec::new();
    for _ in 0..authorities {
        let (owner,next)=name(b,p)?;
        p=next;
        let typ=rd16(b,p)?;let class=rd16(b,p+2)?;
        let len=rd16(b,p+8)? as usize;
        p=p.checked_add(10)?;
        let end=p.checked_add(len)?;
        b.get(p..end)?;
        if typ==2 && class==1 && owner.eq_ignore_ascii_case(expected_name) {
            let (server,server_end)=name(b,p)?;
            if server_end!=end || !valid_labels(&server) {return None;}
            let answer=format!("NS {}",server.to_ascii_lowercase());
            if !servers.contains(&answer) {servers.push(answer);}
        }
        p=end;
    }
    Some(servers)
}

#[cfg(test)]
pub fn parse_reply(b: &[u8], expected_id: u16, expected_name: &str) -> Option<Outcome> {
    parse_reply_checked(b,expected_id,expected_name,false)
}
pub fn parse_reply_checked(b: &[u8], expected_id: u16, expected_name: &str,
    require_aa:bool) -> Option<Outcome> {
    if b.len() < 12 || rd16(b,0)? != expected_id {return None;}
    let flags=rd16(b,2)?;
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 ||
        flags & 0x0040 != 0 {return None;} // QR, opcode, reserved bit
    if rd16(b,4)? != 1 {return None;}
    let mut p=question_end(b,expected_name)?;
    if rd16(b,p)? != 1 || rd16(b,p+2)? != 1 {return None;}
    p+=4;
    // Only a reply to this exact question can report truncation or an error.
    if flags & 0x0200 != 0 {return Some(Outcome::Truncated);}
    let rcode=(flags & 15) as u8;
    // SERVFAIL and REFUSED normally carry AA=0, even from the zone's own
    // servers. Report them so the scheduler can retry and back off at once
    // instead of waiting out the full timeout.
    if rcode != 0 && rcode != 3 {return Some(Outcome::Error(rcode));}
    let authoritative=flags&0x0400!=0;
    let referral_allowed=require_aa && !authoritative && rcode==0 && rd16(b,6)?==0;
    if require_aa && !authoritative && !referral_allowed {return None;}
    let answers=rd16(b,6)?;
    let authorities=rd16(b,8)?;
    if answers==0 {
        if negative_has_soa(b,p,authorities,expected_name)? {
            if require_aa && !authoritative {return None;}
            return Some(if rcode==3 {Outcome::NxDomain} else {Outcome::NoData});
        }
        if rcode==0 {
            let servers=exact_referral_ns(b,p,authorities,expected_name)?;
            if !servers.is_empty() {return Some(Outcome::Positive(servers));}
        }
        return None;
    }
    let mut addresses=Vec::new();
    let mut aliases=Vec::new();
    for _ in 0..answers {
        let (owner,next)=name(b,p)?;
        p=next;
        let typ=rd16(b,p)?;
        let class=rd16(b,p+2)?;
        let len=rd16(b,p+8)? as usize;
        p=p.checked_add(10)?;
        let data=b.get(p..p.checked_add(len)?)?;
        if class==1 {
            match (typ,len) {
                (1,4) => addresses.push((owner,Ipv4Addr::new(data[0],data[1],data[2],data[3]).to_string())),
                (5,_) => {
                    let (cname,end)=name(b,p)?;
                    if end!=p+len {return None;}
                    aliases.push((owner,cname));
                },
                _ => {}
            }
        }
        p+=len;
    }
    let mut found=Vec::new();
    let mut current=expected_name.to_owned();
    let mut visited=Vec::new();
    for _ in 0..=aliases.len() {
        if visited.iter().any(|seen:&String|seen.eq_ignore_ascii_case(&current)) {break;}
        visited.push(current.clone());
        if rcode==0 {
            for (owner,address) in &addresses {
                if owner.eq_ignore_ascii_case(&current) {found.push(address.clone());}
            }
        }
        let Some((_,target))=aliases.iter().find(|(owner,_)|owner.eq_ignore_ascii_case(&current)) else {break};
        found.push(format!("CNAME {}",target.chars().flat_map(char::escape_default).collect::<String>()));
        current=target.clone();
    }
    if !found.is_empty() {Some(Outcome::Positive(found))}
    else {None} // Unrelated answer RRs cannot prove the QNAME exists or is absent.
}

pub(crate) fn parse_ns_reply_checked(b:&[u8],expected_id:u16,expected_name:&str)
    ->Option<Vec<String>> {
    if b.len()<12 || rd16(b,0)?!=expected_id {return None;}
    let flags=rd16(b,2)?;
    if flags&0x8000==0 || flags&0x0200!=0 || flags&0x7800!=0 ||
        flags&0x0040!=0 || flags&15!=0 || rd16(b,4)?!=1 {return None;}
    let mut p=question_end(b,expected_name)?;
    if rd16(b,p)?!=2 || rd16(b,p+2)?!=1 {return None;}
    p+=4;
    let records=usize::from(rd16(b,6)?)+usize::from(rd16(b,8)?);
    let mut servers=Vec::new();
    for _ in 0..records {
        let (owner,next)=name(b,p)?;
        p=next;
        let typ=rd16(b,p)?;let class=rd16(b,p+2)?;
        let len=rd16(b,p+8)? as usize;
        p=p.checked_add(10)?;
        let end=p.checked_add(len)?;
        b.get(p..end)?;
        if typ==2 && class==1 && owner.eq_ignore_ascii_case(expected_name) {
            let (server,server_end)=name(b,p)?;
            if server_end!=end {return None;}
            let server=server.to_ascii_lowercase();
            if valid_labels(&server) &&
                !servers.iter().any(|known:&String|known.eq_ignore_ascii_case(&server)) {
                servers.push(server);
            }
        }
        p=end;
    }
    Some(servers)
}

pub(crate) fn parse_aaaa_reply_checked(b:&[u8],expected_id:u16,expected_name:&str)
    ->Option<Vec<Ipv6Addr>> {
    if b.len()<12 || rd16(b,0)?!=expected_id {return None;}
    let flags=rd16(b,2)?;
    if flags&0x8000==0 || flags&0x0200!=0 || flags&0x7800!=0 ||
        flags&0x0040!=0 || flags&15!=0 || rd16(b,4)?!=1 {return None;}
    let mut p=question_end(b,expected_name)?;
    if rd16(b,p)?!=28 || rd16(b,p+2)?!=1 {return None;}
    p+=4;
    let mut addresses=Vec::new();
    for _ in 0..rd16(b,6)? {
        let (owner,next)=name(b,p)?;
        p=next;
        let typ=rd16(b,p)?;let class=rd16(b,p+2)?;
        let length=rd16(b,p+8)? as usize;
        p=p.checked_add(10)?;
        let data=b.get(p..p.checked_add(length)?)?;
        if typ==28 && class==1 && length==16 &&
            owner.eq_ignore_ascii_case(expected_name) {
            addresses.push(Ipv6Addr::from(<[u8;16]>::try_from(data).ok()?));
        }
        p+=length;
    }
    Some(addresses)
}

/// One DNS exchange over TCP (RFC 7766 framing), bounded by `timeout` per step.
pub fn tcp_exchange(addr:SocketAddr,packet:&[u8],timeout:Duration)->Option<Vec<u8>> {
    let deadline=Instant::now()+timeout;
    let remaining=||deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero());
    let mut stream=TcpStream::connect_timeout(&addr,remaining()?).ok()?;
    let _=stream.set_nodelay(true);
    let mut message=Vec::with_capacity(packet.len()+2);
    message.extend_from_slice(&u16::try_from(packet.len()).ok()?.to_be_bytes());
    message.extend_from_slice(packet);
    stream.set_write_timeout(Some(remaining()?)).ok()?;
    stream.write_all(&message).ok()?;
    let mut length=[0u8;2];
    stream.set_read_timeout(Some(remaining()?)).ok()?;
    stream.read_exact(&mut length).ok()?;
    let mut reply=vec![0u8;usize::from(u16::from_be_bytes(length))];
    stream.set_read_timeout(Some(remaining()?)).ok()?;
    stream.read_exact(&mut reply).ok()?;
    Some(reply)
}
/// Repeat an A question over TCP after a truncated UDP reply.
pub fn tcp_query(addr:SocketAddr,name:&str,require_aa:bool,timeout:Duration)->Option<Outcome> {
    let id=random_id();
    let mut packet=query(name,id);
    if require_aa {packet[2]&=!1;}
    let reply=tcp_exchange(addr,&packet,timeout)?;
    parse_reply_checked(&reply,id,name,require_aa)
}

#[cfg_attr(not(any(xdp,xdp_full)),allow(dead_code))]
fn sum_words(bytes: &[u8]) -> u32 {
    let mut sum=0u32;
    for chunk in bytes.chunks(2) {
        sum+=u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]) as u32;
    }
    sum
}
#[cfg_attr(not(any(xdp,xdp_full)),allow(dead_code))]
fn finish_checksum(mut sum:u32) -> u16 {
    while sum>>16 != 0 {sum=(sum&0xffff)+(sum>>16);}
    !(sum as u16)
}
#[cfg_attr(not(any(xdp,xdp_full)),allow(dead_code))]
fn checksum(bytes:&[u8])->u16 {finish_checksum(sum_words(bytes))}

#[cfg_attr(not(any(xdp,xdp_full)),allow(dead_code))]
pub fn ethernet_ipv4_udp_into(payload: &[u8], src_mac: [u8;6], dst_mac: [u8;6],
    src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16,
    b:&mut Vec<u8>) -> Result<(),String> {
    let udp_len=8usize.checked_add(payload.len()).ok_or("DNS packet too large")?;
    let ip_len=20usize.checked_add(udp_len).ok_or("DNS packet too large")?;
    if ip_len > 1500 {return Err("DNS packet exceeds 1500-byte MTU".into());}
    b.clear(); b.resize(14+ip_len,0);
    b[..6].copy_from_slice(&dst_mac); b[6..12].copy_from_slice(&src_mac);
    b[12..14].copy_from_slice(&[0x08,0x00]); // EtherType IPv4
    b[14]=0x45; b[16..18].copy_from_slice(&(ip_len as u16).to_be_bytes());
    b[20..22].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't fragment
    b[22]=64; b[23]=17;
    b[26..30].copy_from_slice(&src_ip.octets());
    b[30..34].copy_from_slice(&dst_ip.octets());
    let ip_sum=checksum(&b[14..34]);b[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    b[34..36].copy_from_slice(&src_port.to_be_bytes());
    b[36..38].copy_from_slice(&dst_port.to_be_bytes());
    b[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
    b[42..].copy_from_slice(payload);
    let sum=finish_checksum(sum_words(&src_ip.octets())+sum_words(&dst_ip.octets())+
        17+udp_len as u32+sum_words(&b[34..]));
    b[40..42].copy_from_slice(&(if sum==0 {0xffff} else {sum}).to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(question: &str, flags: u16, answers: &[u8], count: u16) -> Vec<u8> {
        let mut packet = query(question, 77);
        packet[2..4].copy_from_slice(&flags.to_be_bytes());
        packet[6..8].copy_from_slice(&count.to_be_bytes());
        packet[8..10].copy_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(answers);
        let mut soa_data=b"\x02ns\x07example\x04test\x00\x0ahostmaster\x07example\x04test\x00".to_vec();
        soa_data.extend_from_slice(&[0;20]);
        packet.extend(record(b"\x07example\x04test\x00",6,&soa_data));
        packet
    }
    fn record(owner: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
        let mut rr = owner.to_vec();
        rr.extend_from_slice(&kind.to_be_bytes());
        rr.extend_from_slice(&1u16.to_be_bytes());
        rr.extend_from_slice(&60u32.to_be_bytes());
        rr.extend_from_slice(&(data.len() as u16).to_be_bytes());
        rr.extend_from_slice(data);
        rr
    }
    #[test] fn ns_discovery_accepts_only_matching_owner_and_compressed_target() {
        let mut reply=query("example.test",77);
        let end=reply.len();
        reply[end-4..end-2].copy_from_slice(&2u16.to_be_bytes());
        reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        reply[6..8].copy_from_slice(&2u16.to_be_bytes());
        reply.extend(record(&[0xc0,12],2,b"\x03ns1\xc0\x0c"));
        reply.extend(record(b"\x05other\x04test\x00",2,b"\x03ns2\xc0\x0c"));
        assert_eq!(parse_ns_reply_checked(&reply,77,"example.test"),
            Some(vec!["ns1.example.test".into()]));
        assert_eq!(parse_ns_reply_checked(&reply,78,"example.test"),None);
    }
    #[test] fn aaaa_discovery_requires_the_asked_name_and_question_type() {
        let mut reply=query("ns.example.test",77);
        let end=reply.len();
        reply[end-4..end-2].copy_from_slice(&28u16.to_be_bytes());
        reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.extend(record(&[0xc0,12],28,&[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]));
        assert_eq!(parse_aaaa_reply_checked(&reply,77,"ns.example.test"),
            Some(vec![Ipv6Addr::LOCALHOST]));
        assert_eq!(parse_aaaa_reply_checked(&reply,78,"ns.example.test"),None);
        reply[end-4..end-2].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(parse_aaaa_reply_checked(&reply,77,"ns.example.test"),None);
    }
    #[test] fn answer_free_replies_keep_their_status() {
        let negative=response("absent.example.test",0x8183,&[],0);
        let no_data=response("empty.example.test",0x8180,&[],0);
        assert_eq!(parse_reply(&negative,77,"absent.example.test"),Some(Outcome::NxDomain));
        assert_eq!(parse_reply(&no_data,77,"empty.example.test"),Some(Outcome::NoData));
    }
    #[test] fn referral_or_unproved_negative_is_unresolved() {
        let mut referral=query("absent.example.test",77);
        referral[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        referral[8..10].copy_from_slice(&1u16.to_be_bytes());
        referral.extend(record(b"\x07example\x04test\x00",2,
            b"\x02ns\x07example\x04test\x00"));
        assert_eq!(parse_reply(&referral,77,"absent.example.test"),None);
        let mut unproved=query("absent.example.test",77);
        unproved[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        assert_eq!(parse_reply(&unproved,77,"absent.example.test"),None);
    }
    #[test] fn exact_child_referral_is_a_discovered_name() {
        let mut referral=query("child.example.test",77);
        referral[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        referral[8..10].copy_from_slice(&1u16.to_be_bytes());
        referral.extend(record(b"\x05child\x07example\x04test\x00",2,
            b"\x03ns1\x05child\x07example\x04test\x00"));
        assert_eq!(parse_reply_checked(&referral,77,"child.example.test",true),
            Some(Outcome::Positive(vec!["NS ns1.child.example.test".into()])));
    }
    #[test] fn question_matching_ignores_ascii_case_but_rejects_other_names() {
        let mut packet=response("www.example.test",0x8183,&[],0);
        packet[13..16].copy_from_slice(b"WWW");
        assert_eq!(parse_reply(&packet,77,"www.example.test"),Some(Outcome::NxDomain));
        packet[13]=b'x';
        assert_eq!(parse_reply(&packet,77,"www.example.test"),None);
    }
    #[test] fn unrelated_answer_is_not_a_hit() {
        let owner = b"\x05other\x07example\x04test\x00";
        let answer = record(owner, 1, &[10, 0, 0, 8]);
        let packet = response("asked.example.test", 0x8180, &answer, 1);
        assert_eq!(parse_reply(&packet, 77, "asked.example.test"), None);
    }
    #[test] fn wrong_soa_and_truncated_proofs_are_inconclusive() {
        let mut negative=response("missing.example.test",0x8183,&[],0);
        let soa_owner=b"\x07example\x04test\x00";
        let owner=negative.windows(soa_owner.len()).position(|bytes|
            bytes==soa_owner).unwrap();
        // The first occurrence is the question suffix; change only the SOA
        // owner in the authority record.
        let authority=negative[owner+soa_owner.len()..]
            .windows(soa_owner.len()).position(|bytes|
            bytes==soa_owner).unwrap()+owner+soa_owner.len();
        negative[authority+1]=b'x';
        assert_eq!(parse_reply(&negative,77,"missing.example.test"),None);
        for end in 0..negative.len() {
            assert_eq!(parse_reply(&negative[..end],77,"missing.example.test"),None);
        }
    }
    #[test] fn mutated_reply_shapes_never_panic_or_emit_control_characters() {
        let mut positive=query("asked.example.test",77);
        positive[2..4].copy_from_slice(&0x8580u16.to_be_bytes());
        positive[6..8].copy_from_slice(&1u16.to_be_bytes());
        positive.extend(record(&[0xc0,12],1,&[10,0,0,8]));
        let negative=response("asked.example.test",0x8583,&[],0);
        let mut referral=query("asked.example.test",77);
        referral[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        referral[8..10].copy_from_slice(&1u16.to_be_bytes());
        referral.extend(record(&[0xc0,12],2,b"\x03ns1\x07example\x04test\x00"));
        let mut aaaa=query("asked.example.test",77);
        let question_type=aaaa.len()-4;
        aaaa[question_type..question_type+2].copy_from_slice(&28u16.to_be_bytes());
        aaaa[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        aaaa[6..8].copy_from_slice(&1u16.to_be_bytes());
        aaaa.extend(record(&[0xc0,12],28,&[0;16]));
        let templates=[positive,negative,referral,aaaa];
        let mut seed=0x9e3779b97f4a7c15u64;
        for template in &templates {
            for iteration in 0..25_000 {
                let mut packet=template.clone();
                seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
                let edits=(seed as usize%4)+1;
                for _ in 0..edits {
                    seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
                    let at=(seed as usize)%packet.len();
                    packet[at]^=(seed>>24) as u8 | 1;
                }
                if iteration%5==0 {packet.truncate((seed as usize)%packet.len());}
                if iteration%7==0 {packet.extend_from_slice(&[0xff;3]);}
                if let Some(Outcome::Positive(answers))=
                    parse_reply_checked(&packet,77,"asked.example.test",true) {
                    assert!(answers.iter().all(|value|
                        !value.bytes().any(|byte|byte.is_ascii_control())));
                }
                let _=parse_ns_reply_checked(&packet,77,"asked.example.test");
                let _=parse_aaaa_reply_checked(&packet,77,"asked.example.test");
            }
        }
    }
    #[test] fn cname_survives_target_nxdomain() {
        let target = b"\x07missing\x07example\x04test\x00";
        let answer = record(&[0xc0, 12], 5, target);
        let packet = response("alias.example.test", 0x8183, &answer, 1);
        assert_eq!(parse_reply(&packet, 77, "alias.example.test"),
            Some(Outcome::Positive(vec!["CNAME missing.example.test".into()])));
    }
    #[test] fn malformed_cname_length_is_rejected() {
        let mut answer = record(&[0xc0, 12], 5, &[0xc0]);
        answer.extend_from_slice(&[12]);
        let packet = response("alias.example.test", 0x8180, &answer, 1);
        assert_eq!(parse_reply(&packet, 77, "alias.example.test"), None);
    }
    #[test] fn follows_only_the_asked_name_alias_chain() {
        let mut answers=record(&[0xc0,12],5,b"\x03api\x07example\x04test\x00");
        answers.extend(record(b"\x03api\x07example\x04test\x00",1,&[10,0,0,8]));
        answers.extend(record(b"\x05other\x07example\x04test\x00",1,&[10,0,0,9]));
        let packet=response("alias.example.test",0x8180,&answers,3);
        assert_eq!(parse_reply(&packet,77,"alias.example.test"),Some(Outcome::Positive(vec![
            "CNAME api.example.test".into(),"10.0.0.8".into()])));
    }
    #[test] fn escapes_control_characters_in_alias_output() {
        let answer=record(&[0xc0,12],5,b"\x08bad\tname\x07example\x04test\x00");
        let packet=response("alias.example.test",0x8180,&answer,1);
        assert_eq!(parse_reply(&packet,77,"alias.example.test"),Some(Outcome::Positive(vec![
            "CNAME bad\\tname.example.test".into()])));
    }
    #[test] fn truncated_reply_is_reported_but_never_a_hit() {
        // An empty TC reply is what DNS rate limiters send for absent names.
        for flags in [0x8380u16,0x8780,0x8383] {
            let mut r=query("big.example.test",9);
            r[2..4].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(parse_reply_checked(&r,9,"big.example.test",false),Some(Outcome::Truncated));
            assert_eq!(parse_reply_checked(&r,9,"big.example.test",true),Some(Outcome::Truncated));
            assert_eq!(parse_reply_checked(&r,9,"other.example.test",false),None);
            assert_eq!(parse_reply_checked(&r,8,"big.example.test",false),None);
        }
    }
    #[test] fn refused_and_servfail_without_aa_are_errors_in_authoritative_mode() {
        for (flags,code) in [(0x8005u16,5u8),(0x8002,2)] {
            let mut r=query("x.example.test",9);
            r[2..4].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(parse_reply_checked(&r,9,"x.example.test",false),Some(Outcome::Error(code)));
            assert_eq!(parse_reply_checked(&r,9,"x.example.test",true),Some(Outcome::Error(code)));
            assert_eq!(parse_reply_checked(&r,9,"y.example.test",true),None);
        }
        // Positive answers and negative proofs still require AA.
        let negative=response("absent.example.test",0x8183,&[],0);
        assert_eq!(parse_reply_checked(&negative,77,"absent.example.test",true),None);
    }
    #[test] fn root_soa_proves_a_missing_tld() {
        let mut r=query("x1.invalid",77);
        r[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        r[8..10].copy_from_slice(&1u16.to_be_bytes());
        let mut soa=b"\x01a\x0croot-servers\x03net\x00\x05nstld\x0cverisign-grs\x03com\x00".to_vec();
        soa.extend_from_slice(&[0;20]);
        r.extend(record(b"\x00",6,&soa));
        assert_eq!(parse_reply(&r,77,"x1.invalid"),Some(Outcome::NxDomain));
    }
    #[test] fn dotted_single_label_is_not_the_asked_name() {
        let owner=b"\x10www.example.test\x00";
        let mut r=query("www.example.test",77);
        r[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        r[6..8].copy_from_slice(&1u16.to_be_bytes());
        r.extend(record(owner,1,&[10,0,0,99]));
        assert_eq!(parse_reply(&r,77,"www.example.test"),None);
        // The same trick in an SOA owner cannot prove a negative either.
        let mut n=query("a.example.test",77);
        n[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
        n[8..10].copy_from_slice(&1u16.to_be_bytes());
        let mut soa=b"\x02ns\x00\x0ahostmaster\x00".to_vec();
        soa.extend_from_slice(&[0;20]);
        n.extend(record(b"\x0cexample.test\x00",6,&soa));
        assert_eq!(parse_reply(&n,77,"a.example.test"),None);
    }
    #[test] fn underscore_labels_are_valid_names() {
        assert!(valid_labels("_dmarc.example.test"));
        assert!(valid_labels("_sip._tcp.example.test"));
        assert!(!valid_labels("-a.example.test"));
        assert!(!valid_labels("a..example.test"));
    }
    #[test] fn query_ids_are_not_sequential() {
        let ids:Vec<u16>=(0..64).map(|_|random_id()).collect();
        let sequential=ids.windows(2).filter(|w|w[1]==w[0].wrapping_add(1)).count();
        assert!(sequential<4,"{ids:?}");
        let distinct:std::collections::HashSet<_>=ids.iter().collect();
        assert!(distinct.len()>56);
    }
    #[test] fn tcp_fallback_reads_a_framed_reply() {
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr=listener.local_addr().unwrap();
        let server=std::thread::spawn(move||{
            let (mut stream,_)=listener.accept().unwrap();
            let mut length=[0u8;2];stream.read_exact(&mut length).unwrap();
            let mut packet=vec![0u8;usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut packet).unwrap();
            assert_eq!(packet[2]&1,0,"authoritative TCP retry must not request recursion");
            packet[2..4].copy_from_slice(&0x8480u16.to_be_bytes());
            packet[6..8].copy_from_slice(&1u16.to_be_bytes());
            packet.extend_from_slice(&[0xc0,12,0,1,0,1,0,0,0,30,0,4,10,0,0,7]);
            let mut framed=(packet.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&packet);
            stream.write_all(&framed).unwrap();
        });
        assert_eq!(tcp_query(addr,"big.example.test",true,Duration::from_secs(2)),
            Some(Outcome::Positive(vec!["10.0.0.7".into()])));
        server.join().unwrap();
    }
    #[test] fn parser_and_checksum() {
        let q=query("www.example.test",17);
        assert_eq!(q[0..2],[0,17]);
        let mut r=q.clone();
        r[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        r[6..8].copy_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&[0xc0,12,0,1,0,1,0,0,0,30,0,4,10,0,0,8]);
        assert_eq!(parse_reply(&r,17,"www.example.test"),Some(Outcome::Positive(vec!["10.0.0.8".into()])));
        assert_eq!(parse_reply(&r,18,"www.example.test"),None);
        assert_eq!(parse_reply_checked(&r,17,"www.example.test",true),None);
        r[2..4].copy_from_slice(&0x8580u16.to_be_bytes());
        assert!(matches!(parse_reply_checked(&r,17,"www.example.test",true),
            Some(Outcome::Positive(_))));
        let mut frame=Vec::new();
        ethernet_ipv4_udp_into(&q,[1;6],[2;6],Ipv4Addr::new(10,0,0,1),Ipv4Addr::new(10,0,0,2),50000,53,&mut frame).unwrap();
        assert_eq!(checksum(&frame[14..34]),0);
        let mut pseudo=Vec::from(&frame[26..34]);pseudo.extend_from_slice(&[0,17]);
        pseudo.extend_from_slice(&frame[38..40]);pseudo.extend_from_slice(&frame[34..]);
        assert_eq!(checksum(&pseudo),0);
    }
}
