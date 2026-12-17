//! Bounded, reply-aware scheduler for approved recursive DNS resolvers.
use crate::{dns,Backend,Config,Input,Outcome,RateControlMode,Stats};
#[cfg(xdp)]
use crate::xdp;
#[cfg(xdp_full)]
use crate::xdp_full;
#[cfg(uring)]
use crate::uring;
use std::{
    cmp::{Ordering as CmpOrdering,Reverse},
    collections::{BinaryHeap,HashMap,HashSet,VecDeque},
    io::{self,ErrorKind},
    net::{SocketAddr,UdpSocket},
    sync::{atomic::Ordering,mpsc,Arc,Mutex},
    thread,
    time::{Duration,Instant},
};
#[cfg(target_os="linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os="linux")]
use std::ffi::c_void;
#[cfg(any(xdp,xdp_full))]
use std::net::IpAddr;

struct Pacer {rate:u64,tokens:f64,burst:f64,last:Instant}
#[cfg(target_os="linux")]
extern "C" {
    fn setsockopt(fd:i32,level:i32,name:i32,value:*const c_void,length:u32)->i32;
    fn getsockopt(fd:i32,level:i32,name:i32,value:*mut c_void,length:*mut u32)->i32;
}
#[cfg(target_os="linux")]
fn receive_buffer_bytes(sock:&UdpSocket,requested:usize)->Option<usize> {
    const SOL_SOCKET:i32=1;
    const SO_RCVBUF:i32=8;
    const SO_RCVBUFFORCE:i32=33;
    let fd=sock.as_raw_fd();
    let value=i32::try_from(requested).ok()?;
    let opt=&value as *const i32 as *const c_void;
    unsafe {setsockopt(fd,SOL_SOCKET,SO_RCVBUF,opt,4);}
    let actual=||{
        let mut value=0i32;let mut length=4u32;
        let rc=unsafe{getsockopt(fd,SOL_SOCKET,SO_RCVBUF,
            &mut value as *mut i32 as *mut c_void,&mut length)};
        (rc==0 && length==4 && value>=0).then_some(value as usize)
    };
    // An ordinary request may be clamped by rmem_max. Hosts granting
    // CAP_NET_ADMIN can honor the same request with SO_RCVBUFFORCE; otherwise
    // retain the ordinary buffer rather than failing the scan.
    if actual()?<requested.saturating_mul(2) {
        unsafe {setsockopt(fd,SOL_SOCKET,SO_RCVBUFFORCE,opt,4);}
    }
    actual()
}
impl Pacer {
    fn new(rate:u64)->Self {
        let burst=(rate/1000).clamp(1,256) as f64;
        Self{rate,tokens:burst,burst,last:Instant::now()}
    }
    fn set_rate(&mut self,rate:u64) {
        self.refill(Instant::now());self.rate=rate;
        self.burst=(rate/1000).clamp(1,256) as f64;
        self.tokens=self.tokens.min(self.burst);
    }
    fn refill(&mut self,now:Instant) {
        self.tokens=(self.tokens+now.duration_since(self.last).as_secs_f64()*self.rate as f64)
            .min(self.burst);
        self.last=now;
    }
    fn can_send(&mut self,now:Instant)->bool {self.refill(now);self.tokens>=1.0}
    fn spend(&mut self) {self.tokens=(self.tokens-1.0).max(0.0);}
    fn time_to_token(&mut self,now:Instant)->Duration {
        self.refill(now);
        if self.tokens>=1.0 {Duration::ZERO}
        else {Duration::from_secs_f64((1.0-self.tokens)/self.rate as f64)}
    }
}

// The campaign can request a high ceiling while this guard reacts inside a
// chunk. Old in-flight failures are excluded after a cut to prevent repeated
// backoff for one burst.
struct GlobalController {
    ceiling:u64,probe_ceiling:u64,floor:u64,rate:u64,cuts:u64,
    window_start:Instant,window_epoch:Instant,window_good:u64,window_bad:u64,
    window_by_resolver:Vec<(u64,u64)>,
    last_success:Instant,has_success:bool,last_cut:Option<Instant>,
    last_increase:Instant,clean_success:u64,
    last_near_ceiling_cut:Option<Instant>,last_probe_change:Instant,
}
impl GlobalController {
    fn new(rate:u64,ceiling:u64,now:Instant,resolvers:usize)->Self {
        Self{ceiling,probe_ceiling:ceiling,floor:(rate/4).max(100).min(rate),rate,cuts:0,
            window_start:now,window_epoch:now,window_good:0,window_bad:0,
            last_success:now,has_success:false,
            window_by_resolver:vec![(0,0);resolvers],
            last_cut:(rate<ceiling).then_some(now),last_increase:now,clean_success:0,
            last_near_ceiling_cut:None,last_probe_change:now}
    }
    fn observe(&mut self,good:bool,now:Instant,sent_at:Instant,resolver:usize) {
        if good {self.last_success=now;self.has_success=true;}
        if sent_at<self.window_epoch ||
            self.last_cut.is_some_and(|at|sent_at<=at) {return;}
        if good {self.window_good+=1;self.clean_success+=1;
            self.window_by_resolver[resolver].0+=1;
        } else {self.clean_success=0;self.window_bad+=1;
            self.window_by_resolver[resolver].1+=1;
        }
    }
    fn cut(&mut self,now:Instant,reason:&'static str)->Option<(u64,&'static str)> {
        if reason=="recent_failures" &&
            self.rate.saturating_mul(10)>=self.probe_ceiling.saturating_mul(8) {
            if self.last_near_ceiling_cut.is_some_and(|at|
                now.saturating_duration_since(at)<=Duration::from_secs(60)) {
                self.probe_ceiling=self.probe_ceiling.min(
                    self.rate.saturating_mul(9)/10).max(self.floor);
                self.last_probe_change=now;
            }
            self.last_near_ceiling_cut=Some(now);
        }
        let next=(self.rate/2).max(self.floor);
        self.last_cut=Some(now);self.last_increase=now;
        self.window_start=now;self.window_epoch=now;
        self.window_good=0;self.window_bad=0;
        self.window_by_resolver.fill((0,0));
        self.clean_success=0;
        if next==self.rate {return None;}
        self.rate=next;self.cuts+=1;
        Some((next,reason))
    }
    #[cfg(test)]
    fn tick(&mut self,now:Instant,pending:usize,timeout:Duration)->Option<(u64,&'static str)> {
        self.tick_with_work(now,pending,timeout,true)
    }
    fn tick_with_work(&mut self,now:Instant,pending:usize,timeout:Duration,
        fresh_remaining:bool)->Option<(u64,&'static str)> {
        let can_cut=self.last_cut.map_or(true,|at|
            now.saturating_duration_since(at)>=Duration::from_secs(2));
        // The first reply can legitimately arrive after half the configured
        // timeout. Do not halve the rate before that first deadline expires.
        let quiet_for=if self.has_success {
            timeout.div_f64(2.0).max(Duration::from_secs(1))
        } else {timeout};
        if can_cut && fresh_remaining && pending>=64 &&
            now.saturating_duration_since(self.last_success)>=quiet_for {
            return self.cut(now,"no_conclusive_replies");
        }
        // One sick resolver is handled by its own cooldown. A shared rate cut
        // needs evidence from at least two independently addressed resolvers.
        let active=self.window_by_resolver.iter().filter(|(good,bad)|
            *good+*bad>0).count();
        let degraded=self.window_by_resolver.iter().filter(|(good,bad)|
            *bad>=3 && *bad*200>=*good+*bad).count();
        // A brief timeout burst can exceed the failure threshold even while
        // the pool is still completing answers at its requested rate. Only
        // cut the shared pacer when useful throughput actually falls.
        let elapsed_us=now.saturating_duration_since(self.window_start)
            .as_micros().min(u128::from(u64::MAX)) as u64;
        let expected=self.rate.saturating_mul(elapsed_us)/1_000_000;
        let throughput_low=elapsed_us>=200_000 &&
            self.window_good.saturating_mul(100)<expected.saturating_mul(90);
        if can_cut && (fresh_remaining || pending>0) && self.window_bad>=8 &&
            self.window_bad*200>=self.window_good+self.window_bad &&
            degraded>=active.div_ceil(2).max(2).min(active) && throughput_low {
            return self.cut(now,"recent_failures");
        }
        // A brief shared outage should not leave a large brute-force range
        // stranded at half speed for minutes. Recover in measured steps once
        // post-cut attempts have produced a mostly clean cohort. Occasional
        // failure of one address does not freeze the shared recovery.
        if fresh_remaining && self.probe_ceiling<self.ceiling &&
            now.saturating_duration_since(self.last_probe_change)>=Duration::from_secs(60) &&
            self.rate.saturating_mul(10)>=self.probe_ceiling.saturating_mul(9) &&
            self.window_good>=256 &&
            self.window_bad.saturating_mul(500)<=self.window_good+self.window_bad {
            let step=(self.probe_ceiling/16).max(1);
            self.probe_ceiling=self.probe_ceiling.saturating_add(step).min(self.ceiling);
            self.last_probe_change=now;
            eprintln!("global_probe_ceiling={} cause=clean_probe",self.probe_ceiling);
        }
        // A clean but inflight-limited path can complete far fewer queries
        // than the advertised send cap. Raising that cap cannot add useful
        // throughput and makes the next chunk start at an unmeasured rate.
        let completion_near_rate=elapsed_us>=500_000 &&
            self.window_good.saturating_mul(100)>=expected.saturating_mul(80);
        if fresh_remaining && self.rate<self.probe_ceiling && self.clean_success>=256 &&
            completion_near_rate &&
            self.last_cut.is_some_and(|at|
                now.saturating_duration_since(at)>=Duration::from_secs(6)) &&
            self.window_bad*500<=self.window_good+self.window_bad &&
            now.saturating_duration_since(self.last_increase)>=Duration::from_secs(3) {
            // Probe in small steps. A ceiling far above the measured rate must
            // not turn a clean warm-up into a multi-thousand QPS jump.
            let step=(self.rate/8).max(1);
            let next=self.rate.saturating_add(step).min(self.probe_ceiling);
            self.rate=next;self.last_increase=now;self.clean_success=0;
            // Replies from packets sent at the previous rate cannot measure
            // throughput or failures at this newly probed rate.
            self.window_start=now;self.window_epoch=now;
            self.window_good=0;self.window_bad=0;
            self.window_by_resolver.fill((0,0));
            return Some((next,"recovery"));
        }
        if now.saturating_duration_since(self.window_start)>=Duration::from_secs(1) {
            self.window_start=now;self.window_good=0;self.window_bad=0;
            self.window_by_resolver.fill((0,0));
        }
        None
    }
}

const STALL_MIN_PENDING:usize=64;
struct SilenceGuard {
    last:Instant,last_conclusive:u64,available_silence:Duration,
}
impl SilenceGuard {
    fn new(now:Instant)->Self {
        Self{last:now,last_conclusive:0,available_silence:Duration::ZERO}
    }
    fn observe(&mut self,now:Instant,conclusive:u64,available:bool)->Duration {
        let elapsed=now.saturating_duration_since(self.last);
        self.last=now;
        if conclusive>self.last_conclusive {
            self.last_conclusive=conclusive;
            self.available_silence=Duration::ZERO;
        } else if available {
            self.available_silence=self.available_silence.saturating_add(elapsed);
        }
        self.available_silence
    }
}

fn socket_drop_counts()->Option<HashMap<u16,u64>> {
    let mut counts=HashMap::new();
    let mut available=false;
    for path in ["/proc/net/udp","/proc/net/udp6"] {
        let Ok(content)=std::fs::read_to_string(path) else {continue};
        available=true;
        for line in content.lines().skip(1) {
            let fields:Vec<_>=line.split_whitespace().collect();
            let Some(port)=fields.get(1).and_then(|value|value.rsplit_once(':'))
                .and_then(|(_,port)|u16::from_str_radix(port,16).ok()) else {continue};
            let Some(drops)=fields.last().and_then(|value|value.parse::<u64>().ok())
                else {continue};
            counts.insert(port,drops);
        }
    }
    available.then_some(counts)
}

struct Job {index:u64,attempts:u8,last:Option<usize>,reason:String}
struct Pending {job:Job,at:Instant,token:u64}

// A TC reply means "ask again over TCP". A few blocking TCP workers do that
// off the UDP event loop. The queue is bounded: when a rate limiter answers
// everything with TC, excess jobs take the ordinary UDP retry path instead.
const TCP_WORKERS:usize=4;
const TCP_QUEUE:usize=256;
struct TcpTask {job:Job,socket:usize,sent_at:Instant,addr:SocketAddr,name:String}
struct TcpResult {job:Job,socket:usize,sent_at:Instant,outcome:Option<Outcome>}
struct TcpFallback {tasks:mpsc::SyncSender<TcpTask>,results:mpsc::Receiver<TcpResult>,busy:usize}
impl TcpFallback {
    fn new(require_aa:bool,timeout:Duration)->Self {
        let (tasks,queue)=mpsc::sync_channel::<TcpTask>(TCP_QUEUE);
        let queue=Arc::new(Mutex::new(queue));
        let (sender,results)=mpsc::channel();
        for _ in 0..TCP_WORKERS {
            let (queue,sender)=(queue.clone(),sender.clone());
            thread::spawn(move||loop {
                let Ok(task)=queue.lock().unwrap().recv() else {break};
                let outcome=dns::tcp_query(task.addr,&task.name,require_aa,timeout);
                if sender.send(TcpResult{job:task.job,socket:task.socket,
                    sent_at:task.sent_at,outcome}).is_err() {break;}
            });
        }
        Self{tasks,results,busy:0}
    }
}
struct Delayed {at:Instant,sequence:u64,job:Job}
impl PartialEq for Delayed {fn eq(&self,other:&Self)->bool {self.at==other.at && self.sequence==other.sequence}}
impl Eq for Delayed {}
impl PartialOrd for Delayed {fn partial_cmp(&self,other:&Self)->Option<CmpOrdering> {Some(self.cmp(other))}}
impl Ord for Delayed {
    fn cmp(&self,other:&Self)->CmpOrdering {
        self.at.cmp(&other.at).then(self.sequence.cmp(&other.sequence))
    }
}

struct Resolver {
    addr:SocketAddr,local:SocketAddr,sock:UdpSocket,
    pending:HashMap<u16,Pending>,deadlines:VecDeque<(Instant,u16)>,ids:dns::IdGen,
    pacer:Pacer,rate:u64,cap:u64,cooldown:Instant,last_backoff:Option<Instant>,
    backoff_level:u8,stable_successes:u32,
    fail_window:VecDeque<bool>,good_run:u32,last_increase:Instant,
    sent:u64,conclusive:u64,failures:u64,latency_buckets:[u64;16],
    drop_start:Option<u64>,recv_buffer_actual:Option<usize>,
}
impl Resolver {
    fn new(addr:SocketAddr,cap:u64,recv_buffer_bytes:usize)->io::Result<Self> {
        #[cfg(not(target_os="linux"))]
        let _=recv_buffer_bytes;
        let bind=if addr.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
        let sock=UdpSocket::bind(bind)?;
        sock.connect(addr)?;
        sock.set_nonblocking(true)?;
        let local=sock.local_addr()?;
        #[cfg(target_os="linux")]
        let recv_buffer_actual=(recv_buffer_bytes>0)
            .then(||receive_buffer_bytes(&sock,recv_buffer_bytes)).flatten();
        #[cfg(not(target_os="linux"))]
        let recv_buffer_actual=None;
        Ok(Self{addr,local,sock,pending:HashMap::new(),deadlines:VecDeque::new(),
            ids:dns::IdGen::new(),pacer:Pacer::new(cap),rate:cap,cap,
            cooldown:Instant::now(),last_backoff:None,backoff_level:0,stable_successes:0,
            fail_window:VecDeque::new(),good_run:0,
            last_increase:Instant::now(),
            sent:0,conclusive:0,failures:0,latency_buckets:[0;16],
            drop_start:socket_drop_counts().and_then(|counts|counts.get(&local.port()).copied()),
            recv_buffer_actual})
    }
    fn next_query_id(&mut self)->u16 {
        loop {
            let id=self.ids.next();
            if !self.pending.contains_key(&id) {return id;}
        }
    }
    fn observe(&mut self,success:bool,now:Instant,sent_at:Instant) {
        if success {
            self.conclusive+=1;
            let millis=now.saturating_duration_since(sent_at).as_millis().max(1);
            let mut bucket=0;
            while bucket<15 && millis>(1u128<<bucket) {bucket+=1;}
            self.latency_buckets[bucket]+=1;
        } else {self.failures+=1;}
        // A burst of requests already in flight can all expire after a backoff.
        // Count their outcomes, but do not halve the rate repeatedly for that
        // one burst or use those old replies as evidence of recovery.
        if self.last_backoff.is_some_and(|at|sent_at<=at) {return;}
        self.fail_window.push_back(!success);
        if self.fail_window.len()>32 {self.fail_window.pop_front();}
        if success {
            self.stable_successes=self.stable_successes.saturating_add(1);
            if self.stable_successes>=1024 && self.last_backoff.is_some_and(|at|
                now.saturating_duration_since(at)>=Duration::from_secs(10)) {
                self.backoff_level=0;
            }
            self.good_run=self.good_run.saturating_add(1);
            if self.good_run>=8 && self.rate<self.cap && now>=self.cooldown &&
                now.duration_since(self.last_increase)>=Duration::from_secs(1) {
                let step=(self.rate/2).min((self.cap/8).max(1)).max(1);
                self.rate=self.rate.saturating_add(step).min(self.cap);
                self.pacer.set_rate(self.rate);
                self.last_increase=now;self.good_run=0;
            }
        } else {
            self.stable_successes=0;
            self.good_run=0;
            let recent=self.fail_window.iter().filter(|&&bad|bad).count();
            // A few name-specific errors do not establish a bad endpoint.
            // Require both a useful sample and a majority of failures; an
            // actual blackhole still trips within eight expired queries.
            if recent>=8 && recent*2>=self.fail_window.len() && now>=self.cooldown {
                self.backoff_level=self.backoff_level.saturating_add(1).min(5);
                let floor=(self.cap/16).min(1000).max(1);
                self.rate=(self.rate/2).max(floor);
                if self.backoff_level>=2 {self.rate=self.rate.min(1000);}
                self.pacer.set_rate(self.rate);
                let pause=Duration::from_secs(2u64<<u32::from(self.backoff_level-1).min(2));
                self.cooldown=now+pause;
                self.last_backoff=Some(now);
                self.last_increase=now;
                self.fail_window.clear();
                eprintln!("resolver={} cooling={}s rate={} backoff_level={} cause=recent_failures",
                    self.addr,pause.as_secs(),self.rate,self.backoff_level);
            }
        }
    }
    fn latency_percentile(&self,percent:u64)->u64 {
        if self.conclusive==0 {return 0;}
        let target=(self.conclusive*percent).div_ceil(100);
        let mut count=0;
        for (i,&n) in self.latency_buckets.iter().enumerate() {
            count+=n;
            if count>=target {return 1u64<<i;}
        }
        1u64<<15
    }
}

// A partially degraded endpoint can keep returning enough good replies to
// evade the majority-failure guard while wasting thousands of retries. Cool
// it only when other endpoints for this same target are demonstrably clean.
fn isolate_outlier(resolvers:&mut [Resolver],i:usize,now:Instant) {
    let suspect=&resolvers[i];
    if now<suspect.cooldown || suspect.fail_window.len()<32 ||
        suspect.fail_window.iter().filter(|&&bad|bad).count()<5 {return;}
    let clean_peers=resolvers.iter().enumerate().filter(|(j,r)|
        *j!=i && r.addr!=suspect.addr && r.fail_window.len()>=32 &&
        r.fail_window.iter().filter(|&&bad|bad).count()<=1)
        .map(|(_,r)|r.addr).collect::<HashSet<_>>().len();
    if clean_peers<2 {return;}
    let r=&mut resolvers[i];
    r.backoff_level=r.backoff_level.saturating_add(1).min(5);
    let floor=(r.cap/16).min(1000).max(1);
    r.rate=(r.rate/2).max(floor);
    if r.backoff_level>=2 {r.rate=r.rate.min(1000);}
    r.pacer.set_rate(r.rate);
    let pause=Duration::from_secs(2u64<<u32::from(r.backoff_level-1).min(2));
    r.cooldown=now+pause;
    r.last_backoff=Some(now);
    r.last_increase=now;
    r.fail_window.clear();
    eprintln!("resolver={} cooling={}s rate={} backoff_level={} cause=peer_relative_failures clean_peers={clean_peers}",
        r.addr,pause.as_secs(),r.rate,r.backoff_level);
}

enum Transport {
    Udp,
    #[cfg(uring)] Uring(Vec<uring::Tx>),
    #[cfg(xdp)] Xdp(xdp::Tx),
    #[cfg(xdp_full)] Full(xdp_full::Tx),
}
impl Transport {
    fn open(c:&Config,resolvers:&[Resolver])->io::Result<Self> {
        #[cfg(not(any(uring,xdp_full)))]
        let _=resolvers;
        match c.backend {
            Backend::Auto=>unreachable!("backend selected before pool starts"),
            Backend::Udp=>Ok(Self::Udp),
            Backend::Uring=>{
                #[cfg(uring)] {
                    let mut tx=Vec::with_capacity(resolvers.len());
                    for resolver in resolvers {tx.push(uring::Tx::open(resolver.sock.as_raw_fd())?);}
                    Ok(Self::Uring(tx))
                }
                #[cfg(not(uring))] {Err(io::Error::new(ErrorKind::Unsupported,"binary was built without io_uring"))}
            }
            Backend::Xdp=>{
                #[cfg(xdp)] {Ok(Self::Xdp(xdp::Tx::open(c,0)?))}
                #[cfg(not(xdp))] {Err(io::Error::new(ErrorKind::Unsupported,"binary was built without AF_XDP"))}
            }
            Backend::XdpFull=>{
                #[cfg(xdp_full)] {
                    let mut endpoints=Vec::with_capacity(resolvers.len());
                    for r in resolvers {
                        let SocketAddr::V4(remote)=r.addr else {unreachable!()};
                        endpoints.push((r.local.port(),remote));
                    }
                    Ok(Self::Full(xdp_full::Tx::open_many(c.iface.as_ref().unwrap(),
                        c.queue,c.xdp_mode,&endpoints)?))
                }
                #[cfg(not(xdp_full))] {Err(io::Error::new(ErrorKind::Unsupported,"binary was built without full AF_XDP"))}
            }
        }
    }
    fn send(&mut self,c:&Config,index:usize,r:&Resolver,packet:&[u8],frame:&mut Vec<u8>,token:u64)->io::Result<()> {
        #[cfg(not(any(xdp,xdp_full)))]
        let _=(c,frame);
        #[cfg(not(uring))]
        let _=(index,token);
        match self {
            Self::Udp=>{r.sock.send(packet).map(|_|())}
            #[cfg(uring)] Self::Uring(tx)=>tx[index].send(packet,token),
            #[cfg(xdp)] Self::Xdp(tx)=>{
                make_frame(c,r,packet,frame)?;tx.send(frame)
            }
            #[cfg(xdp_full)] Self::Full(tx)=>{
                make_frame(c,r,packet,frame)?;tx.send(frame)
            }
        }
    }
    fn flush(&mut self)->io::Result<()> {
        match self {
            Self::Udp=>Ok(()),
            #[cfg(uring)] Self::Uring(tx)=>{for t in tx {t.flush()?;}Ok(())},
            #[cfg(xdp)] Self::Xdp(tx)=>tx.flush(),
            #[cfg(xdp_full)] Self::Full(tx)=>tx.flush(),
        }
    }
    fn drain(&mut self)->io::Result<()> {
        match self {
            Self::Udp=>Ok(()),
            #[cfg(uring)] Self::Uring(tx)=>{for t in tx {t.drain()?;}Ok(())},
            #[cfg(xdp)] Self::Xdp(tx)=>tx.drain(),
            #[cfg(xdp_full)] Self::Full(tx)=>tx.drain(),
        }
    }
    fn take_async_errors(&mut self)->io::Result<Vec<(usize,u64,i32)>> {
        match self {
            #[cfg(uring)] Self::Uring(tx)=>{
                let mut errors=Vec::new();
                for (i,t) in tx.iter_mut().enumerate() {
                    while let Some((token,code))=t.pop_error()? {
                        errors.push((i,token,code));
                    }
                }
                Ok(errors)
            }
            _=>Ok(Vec::new()),
        }
    }
}

#[cfg(any(xdp,xdp_full))]
fn make_frame(c:&Config,r:&Resolver,packet:&[u8],frame:&mut Vec<u8>)->io::Result<()> {
    let (IpAddr::V4(src),IpAddr::V4(dst))=(r.local.ip(),r.addr.ip()) else {
        return Err(io::Error::new(ErrorKind::InvalidInput,"AF_XDP requires IPv4"));
    };
    dns::ethernet_ipv4_udp_into(packet,c.source_mac.unwrap(),c.next_hop_mac.unwrap(),
        src,dst,r.local.port(),r.addr.port(),frame)
        .map_err(|e|io::Error::new(ErrorKind::InvalidInput,e))
}

struct Pool {
    c:Arc<Config>,names:Arc<Input>,stats:Arc<Stats>,out:mpsc::SyncSender<String>,
    errors:Option<mpsc::SyncSender<String>>,resolvers:Vec<Resolver>,transport:Transport,
    #[cfg_attr(not(xdp_full),allow(dead_code))]
    source_lookup:HashMap<(SocketAddr,u16),usize>,group_of_socket:Vec<usize>,
    endpoint_pacers:Vec<Pacer>,global:Pacer,
    control:Option<GlobalController>,
    retry_ready:Vec<VecDeque<Job>>,retry_ready_count:usize,fresh_ready:VecDeque<Job>,
    delayed:BinaryHeap<Reverse<Delayed>>,sequence:u64,send_sequence:u64,
    next:u64,live:usize,rr:usize,per_inflight:usize,
    idle_global:u64,idle_resolvers:u64,send_wouldblock:u64,
    packet:Vec<u8>,frame:Vec<u8>,name:String,reply_name:String,
    tcp:Option<TcpFallback>,tcp_waiting:VecDeque<TcpTask>,
}
impl Pool {
    fn open(c:Arc<Config>,names:Arc<Input>,stats:Arc<Stats>,out:mpsc::SyncSender<String>,
        errors:Option<mpsc::SyncSender<String>>)->io::Result<Self> {
        let addresses=c.resolvers.as_ref().expect("pool selected without resolvers");
        let mut resolvers=Vec::with_capacity(addresses.len()*c.sockets_per_resolver);
        let mut group_of_socket=Vec::with_capacity(resolvers.capacity());
        let recv_buffer_bytes=if c.backend==Backend::XdpFull {0}
            else {c.recv_buffer_bytes};
        for (group,&addr) in addresses.iter().enumerate() {
            for _ in 0..c.sockets_per_resolver {
                let resolver=Resolver::new(addr,c.resolver_rate,recv_buffer_bytes)?;
                eprintln!("resolver={} local_port={} recv_buffer_bytes={} requested={}",
                    addr,resolver.local.port(),
                    resolver.recv_buffer_actual.map_or_else(||"-".into(),|n|n.to_string()),
                    recv_buffer_bytes);
                resolvers.push(resolver);
                group_of_socket.push(group);
            }
        }
        let mut source_lookup=HashMap::with_capacity(resolvers.len());
        for (i,r) in resolvers.iter().enumerate() {
            source_lookup.insert((r.addr,r.local.port()),i);
        }
        let transport=Transport::open(&c,&resolvers)?;
        let endpoint_pacers=addresses.iter().map(|_|Pacer::new(c.resolver_rate)).collect();
        // The global live-job bound already limits the whole pool. Dividing
        // this limit by the original endpoint count strands capacity when
        // many addresses cool or preflight removes them.
        let per_inflight=c.inflight.min(
            (c.resolver_inflight/c.sockets_per_resolver).max(1));
        let global_rate=c.rate;
        let retry_ready=(0..resolvers.len()).map(|_|VecDeque::new()).collect();
        let control=(c.rate_control==RateControlMode::Adaptive)
            .then(||GlobalController::new(global_rate,c.recovery_ceiling,
                Instant::now(),addresses.len()));
        Ok(Self{c,names,stats,out,errors,resolvers,transport,source_lookup,group_of_socket,
            endpoint_pacers,
            global:Pacer::new(global_rate),control,retry_ready,retry_ready_count:0,
            fresh_ready:VecDeque::new(),
            delayed:BinaryHeap::new(),
            sequence:0,send_sequence:0,next:0,live:0,rr:0,per_inflight,
            idle_global:0,idle_resolvers:0,send_wouldblock:0,
            packet:Vec::with_capacity(512),frame:Vec::with_capacity(1600),
            name:String::with_capacity(256),reply_name:String::with_capacity(256),
            tcp:None,tcp_waiting:VecDeque::new()})
    }
    fn socket_ready(&mut self,i:usize,now:Instant,rate_per_endpoint:u64)->bool {
        let group=self.group_of_socket[i];
        if !self.endpoint_pacers[group].can_send(now) {return false;}
        let r=&mut self.resolvers[i];
        let limit=if self.control.is_some() {
            let p95_ms=r.latency_percentile(95).max(16);
            // 1.5 BDPs plus headroom. A blackhole produces no new RTT
            // samples and therefore cannot grow this window by stalling.
            let bdp=rate_per_endpoint.saturating_mul(p95_ms)
                .saturating_mul(3).div_ceil(2000).saturating_add(16);
            let measured=usize::try_from(bdp).unwrap_or(usize::MAX)
                .max(64).min(self.per_inflight);
            if r.backoff_level>=2 {measured.min(32)} else {measured}
        } else {self.per_inflight};
        now>=r.cooldown && r.pending.len()<limit && r.pacer.can_send(now)
    }
    fn other_address_ready(&mut self,group:usize,now:Instant,rate_per_endpoint:u64)->bool {
        (0..self.resolvers.len()).any(|j|self.group_of_socket[j]!=group &&
            self.socket_ready(j,now,rate_per_endpoint))
    }
    fn take_job(&mut self,now:Instant,rate_per_endpoint:u64)->Option<(Job,usize)> {
        let n=self.resolvers.len();
        let several_addresses=self.endpoint_pacers.len()>1;
        for step in 0..n {
            let i=(self.rr+step)%n;
            if !self.socket_ready(i,now,rate_per_endpoint) {continue;}
            let group=self.group_of_socket[i];
            if self.retry_ready_count>0 {
                // Sibling sockets share one address. A retry should go to a
                // different address whenever one can take it; otherwise a
                // lossy server keeps getting its own failed names back.
                let mut same_address=None;
                let mut own_waiting=false;
                for offset in 0..n {
                    let previous=(i+offset+1)%n;
                    if self.retry_ready[previous].is_empty() {continue;}
                    // Never resend on the socket that just failed when another exists.
                    if n>1 && previous==i {own_waiting=several_addresses;continue;}
                    if several_addresses && self.group_of_socket[previous]==group {
                        same_address.get_or_insert(previous);
                        continue;
                    }
                    let job=self.retry_ready[previous].pop_front().unwrap();
                    self.retry_ready_count-=1;
                    return Some((job,i));
                }
                if same_address.is_some() || own_waiting {
                    // Retries outrank fresh work: leave this socket idle so a
                    // socket of another address takes them in this pass.
                    if self.other_address_ready(group,now,rate_per_endpoint) {continue;}
                    if let Some(previous)=same_address {
                        let job=self.retry_ready[previous].pop_front().unwrap();
                        self.retry_ready_count-=1;
                        return Some((job,i));
                    }
                }
            }
            if let Some(job)=self.fresh_ready.pop_front() {return Some((job,i));}
            if self.live<self.c.inflight && self.next<self.names.len() {
                let job=Job{index:self.next,attempts:0,last:None,reason:String::new()};
                self.next+=1;self.live+=1;return Some((job,i));
            }
        }
        None
    }
    fn retry_or_finish(&mut self,job:Job) -> io::Result<()> {
        if job.attempts>=self.c.max_attempts {
            self.live-=1;
            self.stats.unresolved.fetch_add(1,Ordering::Relaxed);
            if let Some(errors)=&self.errors {
                self.names.name_into(job.index,&mut self.name);
                errors.send(format!("{}\t{}\tattempts={}",self.name,job.reason,job.attempts))
                    .map_err(|_|io::Error::new(ErrorKind::BrokenPipe,"errors writer closed"))?;
            }
        } else {
            let shift=(job.attempts-1).min(8) as u32;
            let delay=self.c.retry_delay.saturating_mul(1u32<<shift);
            self.sequence+=1;
            self.delayed.push(Reverse(Delayed{at:Instant::now()+delay,
                sequence:self.sequence,job}));
        }
        Ok(())
    }
    fn dispatch(&mut self)->io::Result<usize> {
        let mut sent=0;
        let now=Instant::now();
        let available=self.resolvers.iter().filter(|r|now>=r.cooldown).count().max(1);
        let rate_per_endpoint=self.global.rate.div_ceil(available as u64);
        while sent<256 {
            // A full TCP fallback queue is a transport bottleneck. Let it
            // drain before sending more UDP queries that may also truncate.
            if !self.tcp_waiting.is_empty() {break;}
            let now=Instant::now();
            if !self.global.can_send(now) {self.idle_global+=1;break;}
            let Some((mut job,i))=self.take_job(now,rate_per_endpoint) else {
                self.idle_resolvers+=1;break;
            };
            let id=self.resolvers[i].next_query_id();
            self.send_sequence=self.send_sequence.wrapping_add(1);
            // Keep the DNS ID for direct lookup, and a generation to reject a
            // completion that arrives after that ID has been reused.
            let token=self.send_sequence.wrapping_shl(16)|u64::from(id);
            self.names.query_into(job.index,id,&mut self.packet,&mut self.name);
            if self.c.require_aa {self.packet[2]&=!1;}
            let result=self.transport.send(&self.c,i,&self.resolvers[i],&self.packet,&mut self.frame,token);
            match result {
                Ok(())=>{
                    job.attempts+=1;job.last=Some(i);
                    if job.attempts>1 {self.stats.retries.fetch_add(1,Ordering::Relaxed);}
                    let at=Instant::now();
                    let r=&mut self.resolvers[i];
                    r.pending.insert(id,Pending{job,at,token});r.deadlines.push_back((at,id));
                    r.pacer.spend();r.sent+=1;
                    self.endpoint_pacers[self.group_of_socket[i]].spend();
                    self.global.spend();self.rr=(i+1)%self.resolvers.len();
                    self.stats.last_queued.store(self.resolvers[i].pending[&id].job.index,Ordering::Relaxed);
                    self.stats.sent.fetch_add(1,Ordering::Relaxed);
                    sent+=1;
                }
                Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                    self.send_wouldblock+=1;
                    if let Some(previous)=job.last {
                        self.retry_ready[previous].push_front(job);
                        self.retry_ready_count+=1;
                    } else {self.fresh_ready.push_front(job);}
                    break;
                }
                Err(e)=>{
                    job.attempts+=1;job.last=Some(i);job.reason=format!("SEND={e}");
                    self.stats.send_error.fetch_add(1,Ordering::Relaxed);
                    self.global.spend();self.resolvers[i].pacer.spend();
                    self.endpoint_pacers[self.group_of_socket[i]].spend();
                    let now=Instant::now();
                    if let Some(control)=&mut self.control {control.observe(false,now,now,self.group_of_socket[i]);}
                    self.resolvers[i].observe(false,now,now);
                    isolate_outlier(&mut self.resolvers,i,now);
                    self.retry_or_finish(job)?;
                }
            }
        }
        Ok(sent)
    }
    fn process_async_send_error(&mut self,i:usize,token:u64,code:i32)->io::Result<()> {
        let id=token as u16;
        if !self.resolvers[i].pending.get(&id).is_some_and(|p|p.token==token) {
            // The reply or timeout already settled this job, or the DNS ID
            // belongs to a later generation. Never fail that later job.
            return Ok(());
        }
        let pending=self.resolvers[i].pending.remove(&id).unwrap();
        let now=Instant::now();
        self.stats.send_error.fetch_add(1,Ordering::Relaxed);
        if let Some(control)=&mut self.control {control.observe(false,now,pending.at,self.group_of_socket[i]);}
        self.resolvers[i].observe(false,now,pending.at);
        isolate_outlier(&mut self.resolvers,i,now);
        let mut job=pending.job;
        job.reason=format!("SEND_CQE={}",io::Error::from_raw_os_error(-code));
        self.retry_or_finish(job)
    }
    fn process_reply(&mut self,i:usize,bytes:&[u8])->io::Result<()> {
        if bytes.len()<2 {self.stats.bad.fetch_add(1,Ordering::Relaxed);
            self.stats.rejected_reply.fetch_add(1,Ordering::Relaxed);return Ok(());}
        let id=u16::from_be_bytes([bytes[0],bytes[1]]);
        let Some(p)=self.resolvers[i].pending.get(&id) else {
            self.stats.bad.fetch_add(1,Ordering::Relaxed);
            self.stats.unmatched_reply.fetch_add(1,Ordering::Relaxed);return Ok(());
        };
        self.names.name_into(p.job.index,&mut self.reply_name);
        let Some(outcome)=dns::parse_reply_checked(bytes,id,&self.reply_name,self.c.require_aa) else {
            self.stats.bad.fetch_add(1,Ordering::Relaxed);
            self.stats.rejected_reply.fetch_add(1,Ordering::Relaxed);return Ok(());
        };
        let pending=self.resolvers[i].pending.remove(&id).unwrap();
        if outcome==Outcome::Truncated {
            self.stats.truncated.fetch_add(1,Ordering::Relaxed);
            let task=TcpTask{job:pending.job,socket:i,sent_at:pending.at,
                addr:self.resolvers[i].addr,name:self.reply_name.clone()};
            let tcp=self.tcp.get_or_insert_with(||TcpFallback::new(self.c.require_aa,self.c.timeout));
            return match tcp.tasks.try_send(task) {
                Ok(())=>{tcp.busy+=1;Ok(())}
                Err(mpsc::TrySendError::Full(task))=>{
                    // The job stays live. A full worker queue must not spend a
                    // DNS attempt or turn a valid answer into unresolved.
                    self.tcp_waiting.push_back(task);
                    Ok(())
                }
                Err(mpsc::TrySendError::Disconnected(task))=>
                    self.settle(task.socket,task.job,task.sent_at,Outcome::Truncated),
            };
        }
        self.settle(i,pending.job,pending.at,outcome)
    }
    fn feed_tcp_queue(&mut self)->io::Result<()> {
        while let Some(task)=self.tcp_waiting.pop_front() {
            let tcp=self.tcp.as_mut().expect("waiting TCP task without workers");
            match tcp.tasks.try_send(task) {
                Ok(())=>tcp.busy+=1,
                Err(mpsc::TrySendError::Full(task))=>{
                    self.tcp_waiting.push_front(task);
                    break;
                }
                Err(mpsc::TrySendError::Disconnected(task))=>
                    self.settle(task.socket,task.job,task.sent_at,Outcome::Truncated)?,
            }
        }
        Ok(())
    }
    fn drain_tcp(&mut self)->io::Result<()> {
        loop {
            let Some(tcp)=&mut self.tcp else {break};
            let Ok(TcpResult{job,socket,sent_at,outcome})=tcp.results.try_recv() else {break};
            tcp.busy-=1;
            let outcome=match outcome {
                Some(outcome) if outcome!=Outcome::Truncated=>{
                    self.stats.tcp_fallback.fetch_add(1,Ordering::Relaxed);
                    outcome
                }
                _=>Outcome::Truncated,
            };
            self.settle(socket,job,sent_at,outcome)?;
        }
        self.feed_tcp_queue()
    }
    fn settle(&mut self,i:usize,mut job:Job,sent_at:Instant,outcome:Outcome)->io::Result<()> {
        self.names.name_into(job.index,&mut self.reply_name);
        let now=Instant::now();
        let success=matches!(&outcome,Outcome::Positive(_)|Outcome::NxDomain|Outcome::NoData);
        if let Some(control)=&mut self.control {control.observe(success,now,sent_at,self.group_of_socket[i]);}
        match outcome {
            Outcome::Positive(answers)=>{
                self.stats.positive.fetch_add(1,Ordering::Relaxed);
                self.live-=1;self.resolvers[i].observe(true,now,sent_at);
                self.out.send(format!("{}\t{}",self.reply_name,answers.join(",")))
                    .map_err(|_|io::Error::new(ErrorKind::BrokenPipe,"output writer closed"))?;
            }
            Outcome::NxDomain=>{
                self.stats.nxdomain.fetch_add(1,Ordering::Relaxed);
                self.live-=1;self.resolvers[i].observe(true,now,sent_at);
            }
            Outcome::NoData=>{
                self.stats.nodata.fetch_add(1,Ordering::Relaxed);
                self.live-=1;self.resolvers[i].observe(true,now,sent_at);
                self.out.send(format!("{}\tNODATA",self.reply_name))
                    .map_err(|_|io::Error::new(ErrorKind::BrokenPipe,"output writer closed"))?;
            }
            Outcome::Error(code)=>{
                self.stats.other.fetch_add(1,Ordering::Relaxed);
                match code {
                    2=>{self.stats.servfail.fetch_add(1,Ordering::Relaxed);}
                    5=>{self.stats.refused.fetch_add(1,Ordering::Relaxed);}
                    _=>{}
                }
                job.reason=format!("RCODE={code}");
                self.resolvers[i].observe(false,now,sent_at);
                isolate_outlier(&mut self.resolvers,i,now);
                self.retry_or_finish(job)?;
            }
            Outcome::Truncated=>{
                // UDP was truncated and TCP was unavailable, full or failed.
                job.reason="TC".into();
                self.resolvers[i].observe(false,now,sent_at);
                isolate_outlier(&mut self.resolvers,i,now);
                self.retry_or_finish(job)?;
            }
        }
        Ok(())
    }
    fn receive(&mut self)->io::Result<()> {
        let mut buffer=[0u8;2048];
        #[cfg(xdp_full)]
        if matches!(&self.transport,Transport::Full(_)) {
            for _ in 0..1024 {
                let packet=match &mut self.transport {
                    Transport::Full(tx)=>tx.recv_from(&mut buffer)?,
                    _=>unreachable!(),
                };
                let Some((size,source,local_port))=packet else {break};
                if let Some(&i)=self.source_lookup.get(&(source,local_port)) {
                    self.process_reply(i,&buffer[..size])?;
                } else {self.stats.bad.fetch_add(1,Ordering::Relaxed);
                    self.stats.unknown_source.fetch_add(1,Ordering::Relaxed);}
            }
            return Ok(());
        }
        for i in 0..self.resolvers.len() {
            for _ in 0..256 {
                match self.resolvers[i].sock.recv(&mut buffer) {
                    Ok(size)=>self.process_reply(i,&buffer[..size])?,
                    Err(e) if e.kind()==ErrorKind::WouldBlock=>break,
                    Err(e) if matches!(e.raw_os_error(),Some(111|113|101|104))=>break,
                    Err(e)=>return Err(e),
                }
            }
        }
        Ok(())
    }
    fn expire(&mut self)->io::Result<()> {
        let now=Instant::now();
        for i in 0..self.resolvers.len() {
            loop {
                let Some(&(at,id))=self.resolvers[i].deadlines.front() else {break};
                if self.resolvers[i].pending.get(&id).map_or(true,|p|p.at!=at) {
                    self.resolvers[i].deadlines.pop_front();continue;
                }
                if now.duration_since(at)<self.c.timeout {break;}
                self.resolvers[i].deadlines.pop_front();
                let mut job=self.resolvers[i].pending.remove(&id).unwrap().job;
                job.reason="TIMEOUT".into();
                self.stats.timeout.fetch_add(1,Ordering::Relaxed);
                if let Some(control)=&mut self.control {control.observe(false,now,at,self.group_of_socket[i]);}
                self.resolvers[i].observe(false,now,at);
                isolate_outlier(&mut self.resolvers,i,now);
                self.retry_or_finish(job)?;
            }
        }
        Ok(())
    }
    fn release_retries(&mut self) {
        let now=Instant::now();
        while self.delayed.peek().is_some_and(|Reverse(job)|job.at<=now) {
            let job=self.delayed.pop().unwrap().0.job;
            self.retry_ready[job.last.unwrap()].push_back(job);
            self.retry_ready_count+=1;
        }
    }
    fn report(&self,elapsed:Duration) {
        self.stats.print(elapsed,&self.names);
        let conclusive=self.stats.positive.load(Ordering::Relaxed)+
            self.stats.nxdomain.load(Ordering::Relaxed)+self.stats.nodata.load(Ordering::Relaxed);
        let available=self.resolvers.iter().filter(|r|Instant::now()>=r.cooldown).count();
        let tested=self.resolvers.iter().filter(|r|r.sent>0).count();
        let ready=self.retry_ready_count;
        let current=self.control.as_ref().map_or(self.c.rate,|control|control.rate);
        let cuts=self.control.as_ref().map_or(0,|control|control.cuts);
        let drop_counts=socket_drop_counts();
        let drops:Option<u64>=self.resolvers.iter().map(|r|{
            let initial=r.drop_start?;
            let current=*drop_counts.as_ref()?.get(&r.local.port())?;
            Some(current.saturating_sub(initial))
        }).sum();
        eprintln!("pool conclusive={} unresolved={} active={} retry_ready={} retry_delayed={} tcp_waiting={} tcp_inflight={} available_resolvers={}/{} tested_resolvers={}/{} global_rate={} global_cuts={} socket_drops={}",
            conclusive,self.stats.unresolved.load(Ordering::Relaxed),self.live,
            ready,self.delayed.len(),self.tcp_waiting.len(),
            self.tcp.as_ref().map_or(0,|tcp|tcp.busy),
            available,self.resolvers.len(),tested,self.resolvers.len(),current,cuts,
            drops.map_or_else(||"-".into(),|value|value.to_string()));
        eprintln!("scheduler_idle global={} resolvers={} wouldblock={}",
            self.idle_global,self.idle_resolvers,self.send_wouldblock);
        let now=Instant::now();
        for r in &self.resolvers {
            eprintln!("resolver_progress={} sent={} conclusive={} failures={} rate={} pending={} cooling_ms={}",
                r.addr,r.sent,r.conclusive,r.failures,r.rate,r.pending.len(),
                r.cooldown.saturating_duration_since(now).as_millis());
        }
    }
    fn run(mut self)->io::Result<()> {
        let start=Instant::now();let mut progress=start;
        let mut silence=SilenceGuard::new(start);
        loop {
            self.receive()?;
            self.drain_tcp()?;
            self.expire()?;
            self.release_retries();
            let pending:usize=self.resolvers.iter().map(|r|r.pending.len()).sum();
            let fresh_remaining=self.next<self.names.len() || !self.fresh_ready.is_empty();
            if let Some(control)=&mut self.control {
                let now=Instant::now();
                if let Some((rate,reason))=control.tick_with_work(now,pending,self.c.timeout,
                    fresh_remaining) {
                    self.global.set_rate(rate);
                    eprintln!("global_rate={rate} cause={reason} cuts={} probe_ceiling={}",
                        control.cuts,control.probe_ceiling);
                }
            }
            let conclusive=self.stats.positive.load(Ordering::Relaxed)+
                self.stats.nxdomain.load(Ordering::Relaxed)+
                self.stats.nodata.load(Ordering::Relaxed);
            let now=Instant::now();
            // A path outage shows as silence while real work is outstanding.
            // A few tail names waiting out retry delays are not an outage:
            // they finish within --max-attempts and go to the unresolved file.
            let demand=fresh_remaining || pending>=STALL_MIN_PENDING;
            let available=demand && self.resolvers.iter().any(|r|now>=r.cooldown);
            let available_silence=silence.observe(now,conclusive,available);
            let failures=self.stats.timeout.load(Ordering::Relaxed)+
                self.stats.other.load(Ordering::Relaxed)+
                self.stats.send_error.load(Ordering::Relaxed);
            let stall_window=self.c.timeout.saturating_mul(4).max(Duration::from_secs(5));
            if self.stats.sent.load(Ordering::Relaxed)>=100 && failures>=100 &&
                available_silence>=stall_window {
                return Err(io::Error::new(ErrorKind::TimedOut,
                    format!("no conclusive DNS reply during {:.1}s of resolver availability after {} failed attempts; check resolver path to {}",
                        available_silence.as_secs_f64(),failures,self.c.domain)));
            }
            if self.next==self.names.len() && self.live==0 {break;}
            let sent=self.dispatch()?;
            self.transport.flush()?;
            for (i,token,code) in self.transport.take_async_errors()? {
                self.process_async_send_error(i,token,code)?;
            }
            if progress.elapsed()>=Duration::from_secs(1) {
                self.report(start.elapsed());progress=Instant::now();
            }
            if sent==0 {
                let wait=self.global.time_to_token(Instant::now());
                if wait.is_zero() {
                    let pause=if self.resolvers.len()<=8 {Duration::from_micros(100)}
                        else {Duration::from_micros(500)};
                    thread::sleep(pause);
                } else {
                    // A fixed 100 us sleep can overshoot most of a token
                    // interval at high rates and strand a healthy pool below
                    // its configured cap. Bound active waiting to 80 us.
                    let spin=Duration::from_micros(80);
                    if wait>spin {thread::sleep(wait-spin);}
                    while !self.global.can_send(Instant::now()) {
                        std::hint::spin_loop();
                    }
                }
            }
        }
        self.transport.drain()?;
        for (i,token,code) in self.transport.take_async_errors()? {
            self.process_async_send_error(i,token,code)?;
        }
        self.report(start.elapsed());
        let drop_counts=socket_drop_counts();
        for r in self.resolvers.iter().filter(|r|r.sent>0 || r.failures>0) {
            let drops=r.drop_start.and_then(|initial|
                drop_counts.as_ref()?.get(&r.local.port())
                    .map(|current|current.saturating_sub(initial)));
            eprintln!("resolver={} sent={} conclusive={} failures={} final_rate={} rtt_p50_le_ms={} rtt_p95_le_ms={} rtt_p99_le_ms={} socket_drops={} recv_buffer_bytes={}",
                r.addr,r.sent,r.conclusive,r.failures,r.rate,
                r.latency_percentile(50),r.latency_percentile(95),r.latency_percentile(99),
                drops.map_or_else(||"-".into(),|value|value.to_string()),
                r.recv_buffer_actual.map_or_else(||"-".into(),|value|value.to_string()));
        }
        Ok(())
    }
}

pub fn run(c:Arc<Config>,names:Arc<Input>,stats:Arc<Stats>,out:mpsc::SyncSender<String>,
    errors:Option<mpsc::SyncSender<String>>)->Result<(),String> {
    Pool::open(c,names,stats,out,errors).map_err(|e|e.to_string())?
        .run().map_err(|e|e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pool(resolvers:&str,sockets:&str)->Pool {
        let dir=std::env::temp_dir().join(format!("subdns-pool-{}-{}",std::process::id(),
            dns::random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let list=dir.join("r.txt");
        std::fs::write(&list,resolvers).unwrap();
        std::fs::write(dir.join("w.txt"),"a\nb\n").unwrap();
        let args=["--domain","example.test","--words",dir.join("w.txt").to_str().unwrap(),
            "--resolvers",list.to_str().unwrap(),"--sockets-per-resolver",sockets,
            "--backend","udp"].map(String::from);
        let c=Arc::new(crate::parse(args).unwrap());
        let names=Arc::new(crate::make_input(&c).unwrap());
        let (tx,_rx)=mpsc::sync_channel(8);
        let pool=Pool::open(c,names,Arc::new(Stats::default()),tx,None).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        pool
    }
    fn queue_retry(pool:&mut Pool,last:usize) {
        pool.retry_ready[last].push_back(Job{index:0,attempts:1,last:Some(last),reason:"TIMEOUT".into()});
        pool.retry_ready_count+=1;
    }

    #[test]
    fn retry_goes_to_a_different_address_with_fanout() {
        let mut pool=test_pool("127.0.0.1:9\n127.0.0.2:9\n","2");
        queue_retry(&mut pool,1);
        let (job,socket)=pool.take_job(Instant::now(),100).unwrap();
        assert_eq!(job.last,Some(1),"the queued retry must go before fresh work");
        assert_ne!(pool.group_of_socket[socket],pool.group_of_socket[1]);
    }

    #[test]
    fn retry_uses_its_own_address_when_no_other_can_take_it() {
        let mut pool=test_pool("127.0.0.1:9\n127.0.0.2:9\n","2");
        let later=Instant::now()+Duration::from_secs(60);
        for socket in 2..4 {pool.resolvers[socket].cooldown=later;}
        queue_retry(&mut pool,1);
        let (job,socket)=pool.take_job(Instant::now(),100).unwrap();
        assert_eq!((job.last,socket),(Some(1),0),"a cooling peer must not strand the retry");
    }

    #[test]
    fn single_address_retries_still_use_a_sibling_socket() {
        let mut pool=test_pool("127.0.0.1:9\n","3");
        queue_retry(&mut pool,1);
        let (job,socket)=pool.take_job(Instant::now(),100).unwrap();
        assert_eq!(job.last,Some(1));
        assert_ne!(socket,1);
    }

    #[test]
    fn query_ids_do_not_follow_the_source_port() {
        let mut resolver=Resolver::new("127.0.0.1:53".parse().unwrap(),100,0).unwrap();
        let port=resolver.local.port();
        let ids:Vec<u16>=(0..16).map(|_|resolver.next_query_id()).collect();
        assert!(ids[0]!=port || ids[1]!=port.wrapping_add(1),"{ids:?}");
        assert!(ids.windows(2).filter(|w|w[1]==w[0].wrapping_add(1)).count()<3,"{ids:?}");
    }

    #[test]
    fn shared_cooldown_does_not_count_as_available_stall_time() {
        let start=Instant::now();
        let mut guard=SilenceGuard::new(start);
        assert_eq!(guard.observe(start+Duration::from_secs(8),0,false),Duration::ZERO);
        assert_eq!(guard.observe(start+Duration::from_secs(12),0,true),
            Duration::from_secs(4));
        assert_eq!(guard.observe(start+Duration::from_secs(13),1,true),
            Duration::ZERO);
        assert_eq!(guard.observe(start+Duration::from_secs(21),1,false),
            Duration::ZERO);
    }

    #[test]
    fn global_guard_brakes_on_silence_and_ignores_old_failures() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,1);
        assert_eq!(control.tick(start+Duration::from_millis(1100),128,
            Duration::from_secs(2)),None);
        let cut=start+Duration::from_millis(2100);
        assert_eq!(control.tick(cut,128,Duration::from_secs(2)),
            Some((2000,"no_conclusive_replies")));
        for _ in 0..128 {control.observe(false,cut+Duration::from_secs(2),start,0);}
        assert_eq!(control.tick(cut+Duration::from_secs(2),0,Duration::from_secs(2)),None);
        assert_eq!(control.rate,2000);
        for _ in 0..8 {
            control.observe(false,cut+Duration::from_secs(3),cut+Duration::from_secs(2),0);
        }
        assert_eq!(control.tick(cut+Duration::from_secs(3),0,Duration::from_secs(2)),
            Some((1000,"recent_failures")));
    }

    #[test]
    fn a_pending_tail_cannot_lower_the_next_chunk_rate() {
        let start=Instant::now();
        let later=start+Duration::from_millis(1100);
        let mut control=GlobalController::new(4000,4000,start,6);
        assert_eq!(control.tick_with_work(later,78,Duration::from_secs(2),false),None);
        assert_eq!(control.rate,4000);
        assert_eq!(control.tick_with_work(later,78,Duration::from_secs(2),true),None);
        assert_eq!(control.tick_with_work(start+Duration::from_millis(2100),78,
            Duration::from_secs(2),false),None);
        assert_eq!(control.tick_with_work(start+Duration::from_millis(2100),78,
            Duration::from_secs(2),true),
            Some((2000,"no_conclusive_replies")));
    }

    #[test]
    fn established_path_still_brakes_after_short_silence() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,2);
        control.observe(true,start+Duration::from_millis(100),start,0);
        assert_eq!(control.tick(start+Duration::from_millis(1200),128,
            Duration::from_secs(2)),Some((2000,"no_conclusive_replies")));
    }

    #[test]
    fn completed_chunk_cannot_cut_after_its_final_reply() {
        let start=Instant::now();
        let now=start+Duration::from_millis(300);
        let mut control=GlobalController::new(4000,4000,start,2);
        for endpoint in 0..2 {
            for _ in 0..8 {control.observe(false,now,start,endpoint);}
        }
        assert_eq!(control.tick_with_work(now,0,Duration::from_secs(2),false),None);
        assert_eq!(control.rate,4000);
        assert_eq!(control.tick_with_work(now,0,Duration::from_secs(2),true),
            Some((2000,"recent_failures")));
    }

    #[test]
    fn global_guard_recovers_gradually_after_clean_replies() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,1);
        let cut=start+Duration::from_secs(2);
        for _ in 0..8 {control.observe(false,cut,start,0);}
        assert_eq!(control.tick(cut,0,Duration::from_secs(2)),
            Some((2000,"recent_failures")));
        let healthy=cut+Duration::from_secs(6);
        control.window_start=healthy-Duration::from_millis(600);
        for _ in 0..1500 {control.observe(true,healthy,healthy-Duration::from_millis(20),0);}
        assert_eq!(control.tick(healthy,0,Duration::from_secs(2)),
            Some((2250,"recovery")));
        assert_eq!(control.tick(healthy+Duration::from_secs(1),0,Duration::from_secs(2)),None);
        let later=healthy+Duration::from_secs(3);
        control.window_start=later-Duration::from_millis(600);
        for _ in 0..1500 {control.observe(true,later,later-Duration::from_millis(20),0);}
        assert_eq!(control.tick(later,0,Duration::from_secs(2)),
            Some((2531,"recovery")));
    }

    #[test]
    fn recovery_probe_uses_only_replies_sent_at_the_new_rate() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,2);
        let cut=start+Duration::from_millis(300);
        for endpoint in 0..2 {
            for _ in 0..8 {control.observe(false,cut,start,endpoint);}
        }
        assert_eq!(control.tick(cut,64,Duration::from_secs(2)),
            Some((2000,"recent_failures")));
        let probe=cut+Duration::from_secs(6);
        control.window_start=probe-Duration::from_millis(600);
        for endpoint in 0..2 {
            for _ in 0..800 {
                control.observe(true,probe,probe-Duration::from_millis(20),endpoint);
            }
        }
        assert_eq!(control.tick(probe,64,Duration::from_secs(2)),
            Some((2250,"recovery")));
        let later=probe+Duration::from_millis(300);
        for endpoint in 0..2 {
            for _ in 0..8 {
                control.observe(false,later,probe-Duration::from_millis(10),endpoint);
            }
        }
        assert_eq!(control.tick(later,64,Duration::from_secs(2)),None);
        assert_eq!(control.rate,2250);
        for endpoint in 0..2 {
            for _ in 0..8 {
                control.observe(false,later,probe+Duration::from_millis(10),endpoint);
            }
        }
        assert_eq!(control.tick(later,64,Duration::from_secs(2)),
            Some((1125,"recent_failures")));
    }

    #[test]
    fn repeated_near_ceiling_cuts_back_off_the_probe_ceiling() {
        let start=Instant::now();
        let mut control=GlobalController::new(8000,8000,start,2);
        assert_eq!(control.cut(start+Duration::from_secs(1),"recent_failures"),
            Some((4000,"recent_failures")));
        assert_eq!(control.probe_ceiling,8000);
        control.rate=8000; // Model recovery before the next failure burst.
        assert_eq!(control.cut(start+Duration::from_secs(30),"recent_failures"),
            Some((4000,"recent_failures")));
        assert_eq!(control.probe_ceiling,7200);
        control.rate=7200;
        assert_eq!(control.cut(start+Duration::from_secs(50),"recent_failures"),
            Some((3600,"recent_failures")));
        assert_eq!(control.probe_ceiling,6480);
        control.rate=6480;
        let clean=start+Duration::from_secs(110);
        for _ in 0..512 {
            control.observe(true,clean,clean-Duration::from_millis(20),0);
        }
        control.tick(clean,0,Duration::from_secs(2));
        assert!(control.probe_ceiling>6480);
        assert!(control.probe_ceiling<=8000);
        assert!(control.rate<=control.probe_ceiling);
    }

    #[test]
    fn late_pre_cut_failures_do_not_delay_recovery() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,1);
        let cut=start+Duration::from_secs(2);
        for _ in 0..8 {control.observe(false,cut,start,0);}
        assert_eq!(control.tick(cut,0,Duration::from_secs(2)),
            Some((2000,"recent_failures")));
        let healthy=cut+Duration::from_secs(6);
        control.window_start=healthy-Duration::from_millis(600);
        for _ in 0..1500 {
            control.observe(true,healthy,healthy-Duration::from_millis(20),0);
        }
        // A timeout from an attempt sent before the cut may arrive after
        // the path is healthy. It must not erase the post-cut evidence.
        control.observe(false,healthy,start,0);
        assert_eq!(control.tick(healthy,0,Duration::from_secs(2)),
            Some((2250,"recovery")));
    }

    #[test]
    fn low_start_rate_recovers_inside_chunk_despite_isolated_failures() {
        let start=Instant::now();
        let mut control=GlobalController::new(3150,6300,start,4);
        let now=start+Duration::from_secs(6);
        control.window_start=now-Duration::from_millis(600);
        for _ in 0..2 {control.observe(false,now,now-Duration::from_millis(10),0);}
        for endpoint in 0..4 {
            for _ in 0..2500 {
                control.observe(true,now,now-Duration::from_millis(10),endpoint);
            }
        }
        assert_eq!(control.tick(now,10,Duration::from_secs(2)),
            Some((3543,"recovery")));
        assert_eq!(control.cuts,0);
    }
    #[test]
    fn clean_inflight_limited_path_does_not_inflate_nominal_rate() {
        let start=Instant::now();
        let mut control=GlobalController::new(8000,50000,start,4);
        let slow=start+Duration::from_secs(6);
        control.window_start=slow-Duration::from_secs(1);
        for _ in 0..1800 {control.observe(true,slow,slow-Duration::from_millis(20),0);}
        assert_eq!(control.tick(slow,2048,Duration::from_secs(2)),None);
        assert_eq!(control.rate,8000);
        let faster=slow+Duration::from_secs(1);
        for _ in 0..7000 {control.observe(true,faster,faster-Duration::from_millis(20),0);}
        assert_eq!(control.tick(faster,2048,Duration::from_secs(2)),
            Some((9000,"recovery")));
    }
    #[test]
    fn draining_tail_cannot_raise_rate_without_fresh_work() {
        let start=Instant::now();
        let mut control=GlobalController::new(1000,2000,start,1);
        let now=start+Duration::from_secs(6);
        control.window_start=now-Duration::from_secs(1);
        for _ in 0..1000 {control.observe(true,now,now-Duration::from_millis(20),0);}
        assert_eq!(control.tick_with_work(now,100,Duration::from_secs(2),false),None);
        assert_eq!(control.rate,1000);
    }

    #[test]
    fn isolated_resolver_failures_do_not_cut_global_rate() {
        let start=Instant::now();
        let mut control=GlobalController::new(4000,4000,start,4);
        let now=start+Duration::from_millis(300);
        for _ in 0..20 {control.observe(false,now,start,0);}
        for endpoint in 1..4 {
            for _ in 0..100 {control.observe(true,now,start,endpoint);}
        }
        assert_eq!(control.tick(now,0,Duration::from_secs(2)),None);
        assert_eq!(control.rate,4000);
        for _ in 0..10 {control.observe(false,now,start,1);}
        assert_eq!(control.tick(now,0,Duration::from_secs(2)),
            Some((2000,"recent_failures")));
    }

    #[test]
    fn completing_at_requested_rate_vetoes_failure_burst_cut() {
        let start=Instant::now();
        let now=start+Duration::from_millis(900);
        let mut control=GlobalController::new(3000,3000,start,6);
        for endpoint in 0..6 {
            for _ in 0..450 {control.observe(true,now,start,endpoint);}
            for _ in 0..10 {control.observe(false,now,start,endpoint);}
        }
        assert_eq!(control.tick(now,64,Duration::from_secs(2)),None);
        assert_eq!(control.rate,3000);

        let mut overloaded=GlobalController::new(3000,3000,start,6);
        for endpoint in 0..6 {
            for _ in 0..100 {overloaded.observe(true,now,start,endpoint);}
            for _ in 0..10 {overloaded.observe(false,now,start,endpoint);}
        }
        assert_eq!(overloaded.tick(now,64,Duration::from_secs(2)),
            Some((1500,"recent_failures")));
    }

    #[test]
    fn large_pool_needs_a_quorum_for_shared_backoff() {
        let start=Instant::now();
        let now=start+Duration::from_millis(600);
        let mut control=GlobalController::new(4000,4000,start,12);
        for endpoint in 0..12 {
            for _ in 0..100 {control.observe(true,now,start,endpoint);}
        }
        for endpoint in 0..2 {
            for _ in 0..10 {control.observe(false,now,start,endpoint);}
        }
        assert_eq!(control.tick(now,0,Duration::from_secs(2)),None);
        for endpoint in 2..6 {
            for _ in 0..10 {control.observe(false,now,start,endpoint);}
        }
        assert_eq!(control.tick(now,0,Duration::from_secs(2)),
            Some((2000,"recent_failures")));
    }

    #[test]
    fn old_inflight_failures_do_not_cascade_backoff() {
        let mut resolver=Resolver::new("127.0.0.1:53".parse().unwrap(),100,1_048_576).unwrap();
        let sent=Instant::now();
        let first_expiry=sent+Duration::from_secs(2);
        for _ in 0..8 {resolver.observe(false,first_expiry,sent);}
        assert_eq!(resolver.rate,50);
        for _ in 0..20 {
            resolver.observe(false,first_expiry+Duration::from_secs(3),sent);
        }
        assert_eq!(resolver.rate,50);
        let fresh_send=first_expiry+Duration::from_secs(3);
        for _ in 0..80 {resolver.observe(true,fresh_send+Duration::from_millis(100),fresh_send);}
        assert_eq!(resolver.rate,62,"a burst of successes must allow only one increase");
        for _ in 0..8 {resolver.observe(true,fresh_send+Duration::from_millis(1200),fresh_send);}
        assert_eq!(resolver.rate,74);
    }

    #[test]
    fn repeatedly_failing_endpoint_enters_bounded_probation() {
        let mut resolver=Resolver::new("127.0.0.1:53".parse().unwrap(),50_000,1_048_576).unwrap();
        let sent=Instant::now();
        let first=sent+Duration::from_secs(2);
        for _ in 0..8 {resolver.observe(false,first,sent);}
        assert_eq!((resolver.backoff_level,resolver.rate),(1,25_000));
        let second_sent=first+Duration::from_secs(3);
        let second=second_sent+Duration::from_secs(2);
        for _ in 0..8 {resolver.observe(false,second,second_sent);}
        assert_eq!((resolver.backoff_level,resolver.rate),(2,1000));
        assert_eq!(resolver.cooldown,second+Duration::from_secs(4));
        for _ in 0..4 {
            let sent=resolver.cooldown+Duration::from_millis(1);
            let failed=sent+Duration::from_secs(2);
            for _ in 0..8 {resolver.observe(false,failed,sent);}
            assert_eq!(resolver.cooldown,failed+Duration::from_secs(8));
        }
    }
    #[test]
    fn mixed_name_failures_do_not_quarantine_healthy_resolver() {
        let mut resolver=Resolver::new("127.0.0.1:53".parse().unwrap(),1000,1_048_576).unwrap();
        let sent=Instant::now();
        for index in 0..320 {
            resolver.observe(index%5>=2,sent+Duration::from_millis(index),sent);
        }
        assert_eq!(resolver.backoff_level,0);
        assert_eq!(resolver.rate,1000);
    }

    #[test]
    fn peer_relative_backoff_targets_only_the_outlier() {
        let addresses=(1..=4).map(|last|
            format!("127.0.0.{last}:53").parse().unwrap()).collect::<Vec<SocketAddr>>();
        let mut resolvers=addresses.iter().map(|&addr|Resolver::new(addr,4000,0).unwrap())
            .collect::<Vec<_>>();
        let sent=Instant::now();
        let now=sent+Duration::from_millis(100);
        for r in &mut resolvers {
            for _ in 0..32 {r.observe(true,now,sent);}
        }
        for _ in 0..5 {resolvers[0].observe(false,now,sent);}
        isolate_outlier(&mut resolvers,0,now);
        assert_eq!((resolvers[0].backoff_level,resolvers[0].rate),(1,2000));
        assert_eq!(resolvers[0].cooldown,now+Duration::from_secs(2));
        assert!(resolvers.iter().skip(1).all(|r|r.backoff_level==0));

        let mut uniform=addresses.iter().map(|&addr|Resolver::new(addr,4000,0).unwrap())
            .collect::<Vec<_>>();
        for r in &mut uniform {
            for index in 0..32 {r.observe(index%5>=2,now,sent);}
        }
        isolate_outlier(&mut uniform,0,now);
        assert!(uniform.iter().all(|r|r.backoff_level==0));

        // Extra sockets to one address are not independent clean peers.
        let mut same=(0..4).map(|_|Resolver::new(addresses[0],4000,0).unwrap())
            .collect::<Vec<_>>();
        for r in &mut same {
            for _ in 0..32 {r.observe(true,now,sent);}
        }
        for _ in 0..5 {same[0].observe(false,now,sent);}
        isolate_outlier(&mut same,0,now);
        assert!(same.iter().all(|r|r.backoff_level==0));
    }
}
