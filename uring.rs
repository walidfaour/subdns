use std::{ffi::{c_int,c_void},io,os::fd::RawFd};

extern "C" {
    fn dns_uring_open(fd:c_int,out:*mut *mut c_void)->c_int;
    fn dns_uring_send(h:*mut c_void,packet:*const u8,length:u32,token:u64)->c_int;
    fn dns_uring_flush(h:*mut c_void)->c_int;
    fn dns_uring_drain(h:*mut c_void,timeout_ms:u32)->c_int;
    fn dns_uring_take_errors(h:*mut c_void)->u64;
    fn dns_uring_pop_error(h:*mut c_void,token:*mut u64,code:*mut i32)->c_int;
    fn dns_uring_close(h:*mut c_void);
}

pub struct Tx(*mut c_void);
impl Tx {
    pub fn open(fd:RawFd)->io::Result<Self> {
        let mut ptr=std::ptr::null_mut();
        let rc=unsafe{dns_uring_open(fd,&mut ptr)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(Self(ptr))}
    }
    pub fn send(&mut self,packet:&[u8],token:u64)->io::Result<()> {
        let rc=unsafe{dns_uring_send(self.0,packet.as_ptr(),packet.len() as u32,token)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn flush(&mut self)->io::Result<()> {
        let rc=unsafe{dns_uring_flush(self.0)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn drain(&mut self)->io::Result<()> {
        let rc=unsafe{dns_uring_drain(self.0,5000)};
        if rc!=0 {Err(io::Error::from_raw_os_error(-rc))} else {Ok(())}
    }
    pub fn take_errors(&mut self)->u64 {unsafe{dns_uring_take_errors(self.0)}}
    pub fn pop_error(&mut self)->io::Result<Option<(u64,i32)>> {
        let mut token=0;let mut code=0;
        let rc=unsafe{dns_uring_pop_error(self.0,&mut token,&mut code)};
        if rc<0 {Err(io::Error::from_raw_os_error(-rc))}
        else if rc==0 {Ok(None)} else {Ok(Some((token,code)))}
    }
}
impl Drop for Tx {fn drop(&mut self){unsafe{dns_uring_close(self.0)}}}
