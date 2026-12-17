use std::{ffi::{c_char,c_int,c_void,CString},io};
use crate::{Config,XdpMode};

extern "C" {
    fn dns_xdp_open(ifname:*const c_char,queue:u32,zero_copy:c_int,out:*mut *mut c_void)->c_int;
    fn dns_xdp_send(h:*mut c_void,packet:*const u8,length:u32)->c_int;
    fn dns_xdp_flush(h:*mut c_void)->c_int;
    fn dns_xdp_drain(h:*mut c_void,timeout_ms:u32)->c_int;
    fn dns_xdp_close(h:*mut c_void);
}
pub struct Tx(*mut c_void);
impl Tx {
    pub fn open(c:&Config,worker_id:usize)->io::Result<Self> {
        Self::probe(c.iface.as_ref().unwrap(),c.queue+worker_id as u32,c.xdp_mode)
    }
    pub fn probe(iface:&str,queue:u32,mode:XdpMode)->io::Result<Self> {
        let iface=CString::new(iface)
            .map_err(|_|io::Error::new(io::ErrorKind::InvalidInput,"NUL in interface name"))?;
        let mut ptr=std::ptr::null_mut();
        let rc=unsafe{dns_xdp_open(iface.as_ptr(),queue,i32::from(mode==XdpMode::Zero),&mut ptr)};
        if rc!=0 {return Err(io::Error::from_raw_os_error(-rc));}
        Ok(Self(ptr))
    }
    pub fn send(&mut self,frame:&[u8])->io::Result<()> {
        let rc=unsafe{dns_xdp_send(self.0,frame.as_ptr(),frame.len() as u32)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn flush(&mut self)->io::Result<()> {
        let rc=unsafe{dns_xdp_flush(self.0)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn drain(&mut self)->io::Result<()> {
        let rc=unsafe{dns_xdp_drain(self.0,5000)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
}
impl Drop for Tx {fn drop(&mut self){unsafe{dns_xdp_close(self.0)}}}
