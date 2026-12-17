use std::{ffi::{c_char,c_int,c_void,CString},io,net::{Ipv4Addr,SocketAddr,SocketAddrV4}};
use crate::XdpMode;

const FILTER:&[u8]=include_bytes!("xdp_filter.bpf.o");

extern "C" {
    fn dns_xdp_full_open(ifname:*const c_char,queue:u32,zero_copy:c_int,
        endpoints:*const Endpoint,endpoint_count:u32,
        program:*const u8,program_len:usize,out:*mut *mut c_void)->c_int;
    fn dns_xdp_full_send(h:*mut c_void,packet:*const u8,length:u32)->c_int;
    fn dns_xdp_full_recv(h:*mut c_void,out:*mut u8,capacity:u32,
        source_ip:*mut u8,source_port:*mut u16,local_port:*mut u16)->c_int;
    fn dns_xdp_full_flush(h:*mut c_void)->c_int;
    fn dns_xdp_full_drain(h:*mut c_void,timeout_ms:u32)->c_int;
    fn dns_xdp_full_close(h:*mut c_void);
}

#[repr(C)]
struct Endpoint {ip:[u8;4],port:u16,local_port:u16}

pub struct Tx(*mut c_void);
impl Tx {
    pub fn open(iface:&str,queue:u32,mode:XdpMode,local_port:u16,
        resolver_ip:Ipv4Addr,resolver_port:u16)->io::Result<Self> {
        Self::open_many(iface,queue,mode,&[(local_port,SocketAddrV4::new(resolver_ip,resolver_port))])
    }
    pub fn open_many(iface:&str,queue:u32,mode:XdpMode,
        endpoints:&[(u16,SocketAddrV4)])->io::Result<Self> {
        require_one_rx_queue(iface)?;
        if queue!=0 {return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "full AF_XDP mode requires queue 0"));}
        if endpoints.is_empty() || endpoints.len()>128 {return Err(io::Error::new(
            io::ErrorKind::InvalidInput,"full AF_XDP requires 1..128 resolvers"));}
        let iface=CString::new(iface).map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,
            "NUL in interface name"))?;
        let endpoints:Vec<Endpoint>=endpoints.iter().map(|(local,addr)|Endpoint{
            ip:addr.ip().octets(),port:addr.port(),local_port:*local}).collect();
        let mut ptr=std::ptr::null_mut();
        let rc=unsafe{dns_xdp_full_open(iface.as_ptr(),queue,i32::from(mode==XdpMode::Zero),
            endpoints.as_ptr(),endpoints.len() as u32,FILTER.as_ptr(),FILTER.len(),&mut ptr)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(Self(ptr))}
    }
    pub fn probe(iface:&str,queue:u32,mode:XdpMode)->io::Result<Self> {
        let sock=std::net::UdpSocket::bind("127.0.0.1:0")?;
        let port=sock.local_addr()?.port();
        Self::open(iface,queue,mode,port,Ipv4Addr::LOCALHOST,53)
    }
    pub fn send(&mut self,frame:&[u8])->io::Result<()> {
        let rc=unsafe{dns_xdp_full_send(self.0,frame.as_ptr(),frame.len() as u32)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn recv(&mut self,out:&mut [u8])->io::Result<Option<usize>> {
        self.recv_from(out).map(|v|v.map(|(n,_,_)|n))
    }
    pub fn recv_from(&mut self,out:&mut [u8])->io::Result<Option<(usize,SocketAddr,u16)>> {
        let mut ip=[0u8;4];let mut port=0u16;let mut local=0u16;
        let rc=unsafe{dns_xdp_full_recv(self.0,out.as_mut_ptr(),out.len() as u32,
            ip.as_mut_ptr(),&mut port,&mut local)};
        if rc>=0 {Ok(Some((rc as usize,SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip),port)),local)))}
        // The C side already dropped a descriptor outside the RX area. Count it
        // as a rejected packet (length 0) instead of aborting the whole scan.
        else if rc==-5 {Ok(Some((0,SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED,0)),0)))}
        else {
            let e=io::Error::from_raw_os_error(-rc);
            if e.kind()==io::ErrorKind::WouldBlock {Ok(None)} else {Err(e)}
        }
    }
    pub fn flush(&mut self)->io::Result<()> {
        let rc=unsafe{dns_xdp_full_flush(self.0)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn drain(&mut self)->io::Result<()> {
        let rc=unsafe{dns_xdp_full_drain(self.0,5000)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
}
impl Drop for Tx {fn drop(&mut self){unsafe{dns_xdp_full_close(self.0)}}}

fn require_one_rx_queue(iface:&str)->io::Result<()> {
    let queues=std::fs::read_dir(format!("/sys/class/net/{iface}/queues"))?;
    let count=queues.filter_map(Result::ok).filter(|e|e.file_name()
        .to_string_lossy().starts_with("rx-")).count();
    if count==1 {Ok(())} else {Err(io::Error::new(io::ErrorKind::Unsupported,
        format!("full AF_XDP mode needs exactly one RX queue; {iface} has {count}")))}
}
