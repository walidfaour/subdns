//! Active DNS enumeration with wordlist, exhaustive and pattern candidate sources.
mod dns;
mod generator;
mod pool;
mod campaign;
mod auto;
#[cfg(xdp)]
mod xdp;
#[cfg(xdp_full)]
mod xdp_full;
#[cfg(uring)]
mod uring;

use std::{
    collections::{HashMap,HashSet,VecDeque},
    env,fs::File,
    io::{self,BufRead,BufReader,BufWriter,IsTerminal,Write},
    net::{IpAddr,SocketAddr,UdpSocket},
    path::{Path,PathBuf},
    sync::{atomic::{AtomicU64,Ordering},mpsc,Arc},
    thread,
    time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};
use dns::Outcome;
#[cfg(xdp)]
use std::net::Ipv4Addr;
#[cfg(uring)]
use std::os::fd::AsRawFd;

const BANNER:&str="+--------------------+
|   SubDNS  v1.0     |
+--------------------+";

const HELP: &str = "subdns --domain example.test --words words.txt [options]
subdns --domain example.test --mode exhaustive --max-length 8 --charset alnum --campaign-dir run [options]
subdns --domain example.test --mode pattern --pattern 'api-?d?d' [options]
subdns --domain example.test --mode exhaustive --max-length 5 --resolvers pool.txt [options]
subdns --recommend --iface eth0 [--queue N]
subdns --probe-xdp --iface eth0 [--queue N] [--xdp-mode copy|zero]

Options
  --mode MODE           wordlist (default), exhaustive or pattern
  --words PATH          Relative labels, full names, or unresolved TSV
  --min-length N        Exhaustive mode starting length (default 1)
  --max-length N        Exhaustive mode ending length (required)
  --charset NAME        alpha, numeric, alnum, alnum-hyphen or custom
  --characters CHARS    Letters, digits and hyphen for custom charset or ?c
  --pattern TEXT        Literal characters and ?a ?d ?x ?h ?c slots
  --start N             Start at zero-based candidate index; also shards campaigns
  --count N             Cover at most N candidates; also bounds campaign shards
  --backend MODE        auto (default), udp, uring, xdp or xdp-full
  --response-mode MODE  Auto-selected, or recursive/authoritative; latter requires AA
  --resolver IP[:port]  One explicit DNS endpoint; omit for discovery
  --rate N              Aggregate start rate in auto mode; manual default 1000
  --resolvers PATH      Approved resolver endpoints, one IP[:port] per line
  --resolver-rate N     Maximum attempts/s per resolver (manual default 100)
  --sockets-per-resolver N  Source sockets per endpoint, 1..16 (auto exhaustive up to 8)
  --rate-control MODE   adaptive by default after discovery; manual default fixed
  --recovery-ceiling N  Adaptive in-chunk ceiling (default --rate)
  --resolver-inflight N Maximum outstanding queries per resolver (default 512)
  --recv-buffer-bytes N Requested UDP receive buffer per pool socket (default 1048576)
  --max-attempts N      Attempts per name across the pool, 1..16 (default 3)
  --retry-delay-ms N    Initial retry delay, 0..60000 (default 250)
  --campaign-dir PATH   Rust-only resumable exhaustive run; repeat command to resume
  --chunk-size N        Candidates per durable campaign chunk (default 20000)
  --min-rate N          Adaptive campaign floor (default 100)
  --max-rate N          Adaptive campaign ceiling (auto default 50000 for authority)
  --control-name NAME   Known positive name checked before every campaign chunk
  --control-address IP  Expected IPv4 answer for --control-name
  --workers N           Worker sockets, 1..64 (pool and full XDP need 1)
  --inflight N          Outstanding queries, 1..60000 (default 4096)
  --timeout-ms N        Response deadline, 100..60000 (default 2000)
  --output PATH         Write positive names and answers as TSV, instead of stdout
  --errors-output PATH  Write inconclusive names and reasons as TSV
  --send-only           Transmit benchmark. No DNS answers are counted.
  --recommend           Probe NIC, eBPF and io_uring support; suggest a backend
  --probe-xdp           Open an AF_XDP socket, report support, send no packets

XDP options (IPv4 only, requires Linux libxdp and interface access)
  --iface NAME          Egress network interface
  --queue N             First TX queue number, one queue per XDP worker (default 0)
  --source-mac XX:...   MAC of the egress interface
  --next-hop-mac XX:... MAC of resolver or router on the local link
  --xdp-mode copy|zero  Require copy or zero-copy mode (default copy)

xdp is AF_XDP transmit with UDP receive. xdp-full installs a DNS-only eBPF
filter and receives through an AF_XDP ring. Full mode currently needs one RX
queue and one worker on queue 0. A resolver pool also uses one worker. Auto
prefers full zero-copy when it can open that path with the supplied interface
and MACs, then io_uring, then UDP.

Without an explicit resolver, the scanner discovers and validates authoritative
DNS endpoints, or selects a checked recursive fallback from default-resolvers.txt.
It starts at a bounded rate and adapts while retaining inconclusive names for
retry. Candidate generation remains controlled by --words/--mode parameters.
Explicit resolver endpoints must be literal IPs, optionally with ports. A record queries
only. Each word may be a relative label, a full name under the target domain,
or the first column of an unresolved TSV. Exhaustive and pattern modes generate
one label. Hyphen is excluded from its first and last position. Positive A,
CNAME, NODATA, and exact delegated NS names go to output. Progress and final
counters go to stderr. Rate 0
is unpaced in single-resolver mode; a pool requires a positive aggregate rate.";

#[derive(Clone,Copy,PartialEq,Debug)]
enum Backend {Auto,Udp,Uring,Xdp,XdpFull}
#[derive(Clone,Copy,PartialEq,Debug)]
enum XdpMode {Copy,Zero}
#[derive(Clone,Copy,PartialEq,Debug)]
enum SourceMode {Wordlist,Exhaustive,Pattern}
#[derive(Clone,Copy,PartialEq,Debug)]
enum RateControlMode {Fixed,Adaptive}
#[derive(Debug)]
struct Config {
    domain:String, words:PathBuf, resolver:SocketAddr, resolvers:Option<Vec<SocketAddr>>,
    resolver_file:Option<PathBuf>,
    rate:u64, recovery_ceiling:u64,resolver_rate:u64,resolver_inflight:usize,
    sockets_per_resolver:usize,
    recv_buffer_bytes:usize,
    rate_control:RateControlMode,
    max_attempts:u8, retry_delay:Duration, workers:usize,
    inflight:usize, timeout:Duration, output:Option<PathBuf>, errors_output:Option<PathBuf>, backend:Backend,
    iface:Option<String>, queue:u32, source_mac:Option<[u8;6]>, next_hop_mac:Option<[u8;6]>,
    xdp_mode:XdpMode,send_only:bool,mode:SourceMode,min_length:usize,max_length:Option<usize>,
    charset:String,characters:Option<String>,pattern:Option<String>,start:u64,count:Option<u64>,
    workers_explicit:bool,require_aa:bool,
}
fn mac(s:&str)->Result<[u8;6],String> {
    let fields:Vec<_>=s.split(':').collect();
    if fields.len()!=6 {return Err("MAC must contain six hex octets".into());}
    let mut out=[0;6];
    for (i,f) in fields.iter().enumerate() {
        if f.len()!=2 {return Err("MAC octets must contain two hex digits".into());}
        out[i]=u8::from_str_radix(f,16).map_err(|_|"invalid MAC hex digit")?;
    }
    Ok(out)
}
fn resolver(s:&str)->Result<SocketAddr,String> {
    if let Ok(a)=s.parse::<SocketAddr>() {return Ok(a);}
    if let Ok(ip)=s.parse::<IpAddr>() {return Ok(SocketAddr::new(ip,53));}
    Err("resolver must be a literal IP, optionally with a port".into())
}
// Files saved by Windows editors often start with a UTF-8 byte order mark.
fn strip_bom(line:&str,line_no:usize)->&str {
    if line_no==0 {line.strip_prefix('\u{feff}').unwrap_or(line)} else {line}
}
// Compare output and input paths by the file they name, so ./a.tsv and
// a.tsv (or a symlink to it) count as the same file.
fn same_file(a:&Path,b:&Path)->bool {
    fn resolved(path:&Path)->Option<PathBuf> {
        if let Ok(full)=std::fs::canonicalize(path) {return Some(full);}
        let parent=path.parent().filter(|dir|!dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        Some(std::fs::canonicalize(parent).ok()?.join(path.file_name()?))
    }
    a==b || matches!((resolved(a),resolved(b)),(Some(x),Some(y)) if x==y)
}
fn load_resolvers(path:&PathBuf)->Result<Vec<SocketAddr>,String> {
    let reader=BufReader::new(File::open(path).map_err(|e|format!("{}: {e}",path.display()))?);
    let mut out=Vec::new();let mut seen=HashSet::new();
    for (line_no,line) in reader.lines().enumerate() {
        let line=line.map_err(|e|e.to_string())?;
        let value=strip_bom(&line,line_no).split('#').next().unwrap_or("").trim();
        if value.is_empty() {continue;}
        let addr=resolver(value).map_err(|e|format!("{}:{}: {e}",path.display(),line_no+1))?;
        if seen.insert(addr) {out.push(addr);}
        if out.len()>128 {return Err("resolver pool supports at most 128 distinct endpoints".into());}
    }
    if out.is_empty() {return Err("resolver pool is empty".into());}
    Ok(out)
}

fn write_stream<W:Write>(writer:W,receiver:mpsc::Receiver<String>)->io::Result<()> {
    let mut writer=BufWriter::new(writer);
    let mut last_flush=Instant::now();
    loop {
        match receiver.recv_timeout(Duration::from_secs(1)) {
            Ok(line)=>{
                writeln!(writer,"{line}")?;
                if last_flush.elapsed()>=Duration::from_secs(1) {
                    writer.flush()?;last_flush=Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout)=>{
                writer.flush()?;last_flush=Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Disconnected)=>return writer.flush(),
        }
    }
}
fn parse(args:impl IntoIterator<Item=String>)->Result<Config,String> {
    let mut c=Config{domain:String::new(),words:PathBuf::new(),
        resolver:SocketAddr::from(([127,0,0,1],53)),resolvers:None,resolver_file:None,
        rate:1000,recovery_ceiling:0,resolver_rate:100,resolver_inflight:512,
        sockets_per_resolver:1,
        recv_buffer_bytes:1_048_576,
        rate_control:RateControlMode::Fixed,
        max_attempts:3,retry_delay:Duration::from_millis(250),
        workers:4,inflight:4096,
        timeout:Duration::from_millis(2000),output:None,errors_output:None,backend:Backend::Auto,
        iface:None,queue:0,source_mac:None,next_hop_mac:None,xdp_mode:XdpMode::Copy,send_only:false,
        mode:SourceMode::Wordlist,min_length:1,max_length:None,charset:"alnum".into(),
        characters:None,pattern:None,start:0,count:None,workers_explicit:false,require_aa:false};
    let mut seen=HashSet::new();
    let mut it=args.into_iter();
    while let Some(key)=it.next() {
        if !seen.insert(key.clone()) {return Err(format!("duplicate option {key}"));}
        if key=="--send-only" {c.send_only=true;continue;}
        let value=it.next().ok_or_else(||format!("{key} needs a value"))?;
        match key.as_str() {
            "--domain"=>c.domain=value.trim_end_matches('.').to_ascii_lowercase(),
            "--mode"=>c.mode=match value.as_str(){
                "wordlist"=>SourceMode::Wordlist,"exhaustive"=>SourceMode::Exhaustive,
                "pattern"=>SourceMode::Pattern,_=>return Err("mode must be wordlist, exhaustive or pattern".into())},
            "--words"=>c.words=PathBuf::from(value),
            "--min-length"=>c.min_length=value.parse().map_err(|_|"invalid min-length")?,
            "--max-length"=>c.max_length=Some(value.parse().map_err(|_|"invalid max-length")?),
            "--charset"=>c.charset=value,
            "--characters"=>c.characters=Some(value),
            "--pattern"=>c.pattern=Some(value),
            "--start"=>c.start=value.parse().map_err(|_|"invalid start")?,
            "--count"=>c.count=Some(value.parse().map_err(|_|"invalid count")?),
            "--resolver"=>c.resolver=resolver(&value)?,
            "--resolvers"=>{
                let path=PathBuf::from(value);
                c.resolvers=Some(load_resolvers(&path)?);c.resolver_file=Some(path);
            }
            "--rate"=>c.rate=value.parse().map_err(|_|"invalid rate")?,
            "--recovery-ceiling"=>c.recovery_ceiling=value.parse()
                .map_err(|_|"invalid recovery-ceiling")?,
            "--resolver-rate"=>c.resolver_rate=value.parse().map_err(|_|"invalid resolver-rate")?,
            "--sockets-per-resolver"=>c.sockets_per_resolver=value.parse()
                .map_err(|_|"invalid sockets-per-resolver")?,
            "--resolver-inflight"=>c.resolver_inflight=value.parse().map_err(|_|"invalid resolver-inflight")?,
            "--recv-buffer-bytes"=>c.recv_buffer_bytes=value.parse()
                .map_err(|_|"invalid recv-buffer-bytes")?,
            "--rate-control"=>c.rate_control=match value.as_str() {
                "fixed"=>RateControlMode::Fixed,"adaptive"=>RateControlMode::Adaptive,
                _=>return Err("rate-control must be fixed or adaptive".into())},
            "--max-attempts"=>c.max_attempts=value.parse().map_err(|_|"invalid max-attempts")?,
            "--retry-delay-ms"=>c.retry_delay=Duration::from_millis(value.parse().map_err(|_|"invalid retry-delay-ms")?),
            "--workers"=>c.workers=value.parse().map_err(|_|"invalid worker count")?,
            "--inflight"=>c.inflight=value.parse().map_err(|_|"invalid inflight count")?,
            "--timeout-ms"=>c.timeout=Duration::from_millis(value.parse().map_err(|_|"invalid timeout")?),
            "--output"=>c.output=Some(PathBuf::from(value)),
            "--errors-output"=>c.errors_output=Some(PathBuf::from(value)),
            "--backend"=>c.backend=match value.as_str() {"auto"=>Backend::Auto,"udp"=>Backend::Udp,"uring"=>Backend::Uring,"xdp"=>Backend::Xdp,"xdp-full"=>Backend::XdpFull,_=>return Err("backend must be auto, udp, uring, xdp or xdp-full".into())},
            "--response-mode"=>c.require_aa=match value.as_str() {"recursive"=>false,
                "authoritative"=>true,_=>return Err("response-mode must be recursive or authoritative".into())},
            "--iface"=>c.iface=Some(value),
            "--queue"=>c.queue=value.parse().map_err(|_|"invalid queue")?,
            "--source-mac"=>c.source_mac=Some(mac(&value)?),
            "--next-hop-mac"=>c.next_hop_mac=Some(mac(&value)?),
            "--xdp-mode"=>c.xdp_mode=match value.as_str() {"copy"=>XdpMode::Copy,"zero"=>XdpMode::Zero,_=>return Err("xdp-mode must be copy or zero".into())},
            _=>return Err(format!("unknown option {key}")),
        }
    }
    if !dns::valid_labels(&c.domain) {return Err("domain must contain valid ASCII DNS labels".into());}
    match c.mode {
        SourceMode::Wordlist if c.words.as_os_str().is_empty()=>
            return Err("--words is required for wordlist mode".into()),
        SourceMode::Exhaustive if c.max_length.is_none()=>
            return Err("--max-length is required for exhaustive mode".into()),
        SourceMode::Pattern if c.pattern.is_none()=>
            return Err("--pattern is required for pattern mode".into()),
        SourceMode::Wordlist if c.pattern.is_some() || c.max_length.is_some()=>
            return Err("choose --mode pattern or exhaustive for generation".into()),
        SourceMode::Exhaustive|SourceMode::Pattern if !c.words.as_os_str().is_empty()=>
            return Err("--words is for wordlist mode".into()),
        _=>{},
    }
    if c.rate>100_000_000 {return Err("--rate must be 0..100000000".into());}
    if !seen.contains("--recovery-ceiling") {c.recovery_ceiling=c.rate;}
    if c.recovery_ceiling<c.rate || c.recovery_ceiling>100_000_000 {
        return Err("--recovery-ceiling must be between --rate and 100000000".into());
    }
    if seen.contains("--recovery-ceiling") && c.rate_control!=RateControlMode::Adaptive {
        return Err("--recovery-ceiling requires --rate-control adaptive".into());
    }
    if seen.contains("--resolver") && c.resolvers.is_some() {
        return Err("choose --resolver or --resolvers".into());
    }
    if c.resolvers.is_some() {
        if !(1..=16).contains(&c.sockets_per_resolver) ||
            c.resolvers.as_ref().unwrap().len().saturating_mul(c.sockets_per_resolver)>128 {
            return Err("--sockets-per-resolver must be 1..16 with at most 128 pool sockets".into());
        }
        if c.rate==0 {return Err("resolver pool requires a positive aggregate --rate".into());}
        if c.send_only {return Err("--send-only is unavailable with a resolver pool".into());}
        if c.resolver_rate==0 || c.resolver_rate>100_000_000 {
            return Err("--resolver-rate must be 1..100000000".into());
        }
        if c.resolver_inflight==0 || c.resolver_inflight>60000 {
            return Err("--resolver-inflight must be 1..60000".into());
        }
        if c.resolver_inflight<c.sockets_per_resolver {
            return Err("--resolver-inflight must be at least --sockets-per-resolver".into());
        }
        if c.recv_buffer_bytes<65_536 || c.recv_buffer_bytes>16_777_216 {
            return Err("--recv-buffer-bytes must be 65536..16777216".into());
        }
        if c.max_attempts==0 || c.max_attempts>16 {
            return Err("--max-attempts must be 1..16".into());
        }
        if c.retry_delay.as_millis()>60000 {
            return Err("--retry-delay-ms must be 0..60000".into());
        }
        if seen.contains("--workers") && c.workers!=1 {
            return Err("resolver pool currently requires --workers 1".into());
        }
        c.workers=1;
    } else if seen.contains("--resolver-rate") || seen.contains("--resolver-inflight") ||
        seen.contains("--sockets-per-resolver") ||
        seen.contains("--rate-control") || seen.contains("--recovery-ceiling") ||
        seen.contains("--recv-buffer-bytes") ||
        seen.contains("--max-attempts") ||
        seen.contains("--retry-delay-ms") {
        return Err("pool rate, buffer, inflight and retry options require --resolvers".into());
    }
    if c.workers==0 || c.workers>64 {return Err("--workers must be 1..64".into());}
    if c.inflight==0 || c.inflight>60000 {return Err("--inflight must be 1..60000".into());}
    if c.timeout.as_millis()<100 || c.timeout.as_millis()>60000 {return Err("--timeout-ms must be 100..60000".into());}
    if c.count==Some(0) {return Err("--count must be positive".into());}
    let writes_to=|input:&Path|[&c.output,&c.errors_output].into_iter().flatten()
        .any(|output|same_file(output,input));
    if let (Some(output),Some(errors))=(&c.output,&c.errors_output) {
        if same_file(output,errors) {
            return Err("--output and --errors-output need different paths".into());
        }
    }
    if c.mode==SourceMode::Wordlist && writes_to(&c.words) {
        return Err("output paths must differ from the wordlist input".into());
    }
    if c.resolver_file.as_deref().is_some_and(|path|writes_to(path)) {
        return Err("output paths must differ from the resolver input".into());
    }
    c.workers_explicit=seen.contains("--workers");
    if c.backend==Backend::Xdp || c.backend==Backend::XdpFull {
        if !c.workers_explicit {c.workers=1;}
        if !c.resolvers.as_ref().map_or(c.resolver.is_ipv4(),|v|v.iter().all(SocketAddr::is_ipv4)) {
            return Err("XDP backend currently requires IPv4 resolvers".into());
        }
        if c.queue.checked_add(c.workers as u32-1).is_none() {return Err("queue range overflow".into());}
        if c.iface.is_none() || c.source_mac.is_none() || c.next_hop_mac.is_none() {
            return Err("XDP requires --iface, --source-mac and --next-hop-mac".into());
        }
        if c.backend==Backend::XdpFull && (c.workers!=1 || c.queue!=0) {
            return Err("xdp-full currently requires one worker on queue 0".into());
        }
    } else if c.backend==Backend::Auto {
        let supplied=u8::from(c.iface.is_some())+u8::from(c.source_mac.is_some())+
            u8::from(c.next_hop_mac.is_some());
        if supplied!=0 && supplied!=3 {
            return Err("auto XDP selection needs --iface, --source-mac and --next-hop-mac together".into());
        }
        if c.xdp_mode!=XdpMode::Copy {return Err("--xdp-mode requires --backend xdp".into());}
    } else if c.iface.is_some() || c.source_mac.is_some() || c.next_hop_mac.is_some() ||
        c.queue!=0 || c.xdp_mode!=XdpMode::Copy {
        return Err("XDP options require --backend xdp".into());
    }
    Ok(c)
}

fn uring_available()->Result<(),String> {
    #[cfg(uring)] {
        let sock=UdpSocket::bind("127.0.0.1:0").map_err(|e|e.to_string())?;
        let ring=uring::Tx::open(sock.as_raw_fd()).map_err(|e|e.to_string())?;
        drop(ring);
        Ok(())
    }
    #[cfg(not(uring))] {Err("not built in".into())}
}

fn xdp_available(iface:&str,queue:u32,mode:XdpMode)->Result<(),String> {
    #[cfg(xdp)] {
        let socket=xdp::Tx::probe(iface,queue,mode).map_err(|e|e.to_string())?;
        drop(socket);
        Ok(())
    }
    #[cfg(not(xdp))] {let _=(iface,queue,mode);Err("not built in".into())}
}

fn xdp_full_available(iface:&str,queue:u32,mode:XdpMode)->Result<(),String> {
    #[cfg(xdp_full)] {
        let socket=xdp_full::Tx::probe(iface,queue,mode).map_err(|e|e.to_string())?;
        drop(socket);
        // Give the driver's queue teardown a short grace period before a new bind.
        thread::sleep(Duration::from_millis(100));
        Ok(())
    }
    #[cfg(not(xdp_full))] {let _=(iface,queue,mode);Err("not built in".into())}
}

fn choose_backend(c:&mut Config) {
    if c.backend!=Backend::Auto {return;}
    let ipv4=c.resolvers.as_ref().map_or(c.resolver.is_ipv4(),|v|v.iter().all(SocketAddr::is_ipv4));
    if ipv4 && c.iface.is_some() && c.source_mac.is_some() &&
        c.next_hop_mac.is_some() &&
        xdp_full_available(c.iface.as_ref().unwrap(),c.queue,XdpMode::Zero).is_ok() {
        c.backend=Backend::XdpFull;c.xdp_mode=XdpMode::Zero;
        if !c.workers_explicit {c.workers=1;}
        eprintln!("auto backend: full AF_XDP zero-copy on {}",c.iface.as_ref().unwrap());
    } else if uring_available().is_ok() {
        c.backend=Backend::Uring;
        eprintln!("auto backend: io_uring");
    } else {
        c.backend=Backend::Udp;
        eprintln!("auto backend: UDP");
    }
}

fn recommend(args:&[String])->Result<(),String> {
    let mut iface=None;let mut queue=0u32;
    let mut it=args.iter();
    while let Some(key)=it.next() {
        let value=it.next().ok_or_else(||format!("{key} needs a value"))?;
        match key.as_str() {
            "--iface"=>iface=Some(value.as_str()),
            "--queue"=>queue=value.parse().map_err(|_|"invalid queue")?,
            _=>return Err(format!("unknown recommendation option {key}")),
        }
    }
    let iface=iface.ok_or("--iface is required for recommendation")?;
    let driver=std::fs::read_link(format!("/sys/class/net/{iface}/device/driver"))
        .ok().and_then(|p|p.file_name().map(|n|n.to_string_lossy().into_owned()))
        .unwrap_or_else(||"unknown".into());
    let full_zero=xdp_full_available(iface,queue,XdpMode::Zero);
    let full_copy=xdp_full_available(iface,queue,XdpMode::Copy);
    let zero=xdp_available(iface,queue,XdpMode::Zero);
    let copy=xdp_available(iface,queue,XdpMode::Copy);
    let uring=uring_available();
    println!("interface={iface} driver={driver} queue={queue}");
    println!("af_xdp_zero={}",if zero.is_ok(){"available".into()}else{format!("unavailable ({})",zero.as_ref().err().unwrap())});
    println!("af_xdp_copy={}",if copy.is_ok(){"available".into()}else{format!("unavailable ({})",copy.as_ref().err().unwrap())});
    println!("af_xdp_full_zero={}",if full_zero.is_ok(){"available".into()}else{format!("unavailable ({})",full_zero.as_ref().err().unwrap())});
    println!("af_xdp_full_copy={}",if full_copy.is_ok(){"available".into()}else{format!("unavailable ({})",full_copy.as_ref().err().unwrap())});
    println!("io_uring={}",if uring.is_ok(){"available".into()}else{format!("unavailable ({})",uring.as_ref().err().unwrap())});
    println!("udp=available");
    println!("suggested={}",if full_zero.is_ok(){"xdp-full --xdp-mode zero"}
        else if uring.is_ok(){"uring"}else{"udp"});
    println!("The suggestion is based on capabilities, not a throughput measurement.");
    Ok(())
}

struct Job {name:String,wire:Vec<u8>}
fn load_words(path:&PathBuf,domain:&str)->io::Result<Vec<Job>> {
    let reader=BufReader::new(File::open(path)?);
    let mut seen=HashSet::new();let mut names=Vec::new();
    let suffix=format!(".{domain}");
    let (mut skipped,mut first_skipped)=(0u64,None);
    for (line_no,line) in reader.lines().enumerate() {
        let line=line?;
        let raw=strip_bom(&line,line_no).split('#').next().unwrap_or("").split('\t').next()
            .unwrap_or("").trim().trim_end_matches('.').to_ascii_lowercase();
        if raw.is_empty() {continue;}
        // The bare apex is a valid candidate; do not turn it into apex.apex.
        let full=if raw==domain {raw.clone()} else {
            let word=raw.strip_suffix(&suffix).unwrap_or(&raw);
            if word.is_empty() {continue;}
            format!("{word}.{domain}")
        };
        if !dns::valid_labels(&full) {
            // One odd entry in a large community list should not stop the scan.
            skipped+=1;first_skipped.get_or_insert(line_no+1);continue;
        }
        if seen.insert(full.clone()) {names.push(Job{wire:dns::query(&full,0),name:full});}
    }
    if let Some(line)=first_skipped {
        eprintln!("wordlist: skipped {skipped} invalid DNS names (first on line {line})");
    }
    Ok(names)
}
enum Source {
    Words(Vec<Job>),
    Generated{gen:generator::Generator,domain:String},
}
struct Input {source:Source,start:u64,count:u64}
impl Input {
    fn len(&self)->u64 {self.count}
    fn name_into(&self,index:u64,out:&mut String) {
        let index=self.start+index;
        match &self.source {
            Source::Words(words)=>{out.clear();out.push_str(&words[index as usize].name);}
            Source::Generated{gen,domain}=>{
                gen.label_into(index,out);out.push('.');out.push_str(domain);
            }
        }
    }
    fn query_into(&self,index:u64,id:u16,out:&mut Vec<u8>,name:&mut String) {
        let index=self.start+index;
        match &self.source {
            Source::Words(words)=>{
                out.clear();out.extend_from_slice(&words[index as usize].wire);
                out[..2].copy_from_slice(&id.to_be_bytes());
            }
            Source::Generated{gen,domain}=>{
                gen.label_into(index,name);name.push('.');name.push_str(domain);
                dns::query_into(name,id,out);
            }
        }
    }
}
fn make_input(c:&Config)->Result<Input,String> {
    let source=match c.mode {
        SourceMode::Wordlist=>Source::Words(load_words(&c.words,&c.domain).map_err(|e|e.to_string())?),
        SourceMode::Exhaustive=>{
            let chars=generator::charset(&c.charset,c.characters.as_deref())?;
            let gen=generator::Generator::exhaustive(chars,c.min_length,c.max_length.unwrap())?;
            Source::Generated{gen,domain:c.domain.clone()}
        }
        SourceMode::Pattern=>{
            let gen=generator::Generator::pattern(c.pattern.as_ref().unwrap(),c.characters.as_deref())?;
            Source::Generated{gen,domain:c.domain.clone()}
        }
    };
    let total=match &source {
        Source::Words(w)=>w.len() as u64,
        Source::Generated{gen,..}=>{
            if gen.max_label_len()+1+c.domain.len()>253 {
                return Err("generated DNS name would be too long".into());
            }
            gen.total()
        }
    };
    if total==0 {return Err("input contains no names".into());}
    if c.start>=total {return Err("--start is past the end of the candidate range".into());}
    let count=c.count.unwrap_or(total-c.start).min(total-c.start);
    Ok(Input{source,start:c.start,count})
}

#[derive(Default)]
struct Stats {sent:AtomicU64,positive:AtomicU64,nxdomain:AtomicU64,nodata:AtomicU64,
    other:AtomicU64,servfail:AtomicU64,refused:AtomicU64,timeout:AtomicU64,
    bad:AtomicU64,unmatched_reply:AtomicU64,rejected_reply:AtomicU64,
    unknown_source:AtomicU64,send_error:AtomicU64,last_queued:AtomicU64,
    retries:AtomicU64,unresolved:AtomicU64,truncated:AtomicU64,tcp_fallback:AtomicU64}
impl Stats {
    fn print(&self,elapsed:Duration,names:&Input) {
        let read=|n:&AtomicU64|n.load(Ordering::Relaxed);
        let sent=read(&self.sent);
        let mut last=String::from("-");
        if sent!=0 {names.name_into(read(&self.last_queued),&mut last);}
        eprintln!("elapsed={:.2}s sent={} positive={} nxdomain={} nodata={} other={} servfail={} refused={} timeout={} truncated={} tcp_fallback={} invalid_reply={} unmatched_reply={} rejected_reply={} unknown_source={} send_error={} retries={} unresolved={} avg_send_pps={:.0} last_queued={}",
            elapsed.as_secs_f64(),read(&self.sent),read(&self.positive),read(&self.nxdomain),
            read(&self.nodata),read(&self.other),read(&self.servfail),read(&self.refused),
            read(&self.timeout),read(&self.truncated),read(&self.tcp_fallback),
            read(&self.bad),read(&self.unmatched_reply),
            read(&self.rejected_reply),read(&self.unknown_source),read(&self.send_error),
            read(&self.retries),read(&self.unresolved),
            sent as f64/elapsed.as_secs_f64().max(0.001),last);
    }
}

struct Pending {index:u64,at:Instant}
#[cfg(xdp)]
struct XdpPath {tx:xdp::Tx,src_ip:Ipv4Addr,dst_ip:Ipv4Addr,src_port:u16,
    dst_port:u16,src_mac:[u8;6],dst_mac:[u8;6]}
#[cfg(xdp_full)]
struct XdpFullPath {tx:xdp_full::Tx,src_ip:Ipv4Addr,dst_ip:Ipv4Addr,src_port:u16,
    dst_port:u16,src_mac:[u8;6],dst_mac:[u8;6]}
enum Tx {Udp, #[cfg(uring)] Uring(uring::Tx), #[cfg(xdp)] Xdp(XdpPath),
    #[cfg(xdp_full)] XdpFull(XdpFullPath)}
impl Tx {
    fn send(&mut self,sock:&UdpSocket,q:&[u8],_frame:&mut Vec<u8>)->io::Result<()> {
        match self {
            Tx::Udp=>{sock.send(q).map(|_|())}
            #[cfg(uring)] Tx::Uring(u)=>u.send(q,0),
            #[cfg(xdp)] Tx::Xdp(x)=>{
                dns::ethernet_ipv4_udp_into(q,x.src_mac,x.dst_mac,
                    x.src_ip,x.dst_ip,x.src_port,x.dst_port,_frame)
                    .map_err(|e|io::Error::new(io::ErrorKind::InvalidInput,e))?;
                x.tx.send(_frame)
            }
            #[cfg(xdp_full)] Tx::XdpFull(x)=>{
                dns::ethernet_ipv4_udp_into(q,x.src_mac,x.dst_mac,
                    x.src_ip,x.dst_ip,x.src_port,x.dst_port,_frame)
                    .map_err(|e|io::Error::new(io::ErrorKind::InvalidInput,e))?;
                x.tx.send(_frame)
            }
        }
    }
    fn recv(&mut self,sock:&UdpSocket,out:&mut [u8])->io::Result<Option<usize>> {
        match self {
            #[cfg(xdp_full)] Tx::XdpFull(x)=>x.tx.recv(out),
            _=>match sock.recv(out) {
                Ok(n)=>Ok(Some(n)),
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>Ok(None),
                Err(e)=>Err(e),
            },
        }
    }
    fn flush(&mut self)->io::Result<()> {
        match self {Tx::Udp=>Ok(()), #[cfg(uring)] Tx::Uring(u)=>u.flush(),
            #[cfg(xdp)] Tx::Xdp(x)=>x.tx.flush(),
            #[cfg(xdp_full)] Tx::XdpFull(x)=>x.tx.flush()}
    }
    fn drain(&mut self)->io::Result<()> {
        match self {Tx::Udp=>Ok(()), #[cfg(uring)] Tx::Uring(u)=>u.drain(),
            #[cfg(xdp)] Tx::Xdp(x)=>x.tx.drain(),
            #[cfg(xdp_full)] Tx::XdpFull(x)=>x.tx.drain()}
    }
    fn take_async_errors(&mut self)->u64 {
        match self {#[cfg(uring)] Tx::Uring(u)=>u.take_errors(),_=>0}
    }
}

fn worker(worker_id:usize,c:Arc<Config>,names:Arc<Input>,next:Arc<AtomicU64>,
    stats:Arc<Stats>,out:mpsc::SyncSender<String>,
    errors:Option<mpsc::SyncSender<String>>)->io::Result<()> {
    let bind=if c.resolver.is_ipv4() {"0.0.0.0:0"} else {"[::]:0"};
    let sock=UdpSocket::bind(bind)?;
    sock.connect(c.resolver)?;
    sock.set_nonblocking(true)?;
    let mut tx=match c.backend {
        Backend::Auto=>unreachable!("selected before workers start"),
        Backend::Udp=>Tx::Udp,
        Backend::Uring=>{
            #[cfg(uring)] {Tx::Uring(uring::Tx::open(sock.as_raw_fd())?)}
            #[cfg(not(uring))] {return Err(io::Error::new(io::ErrorKind::Unsupported,"binary was built without io_uring"));}
        }
        Backend::Xdp=>{
            #[cfg(xdp)] {
                let local=sock.local_addr()?;
                let src_ip=match local.ip() {IpAddr::V4(ip)=>ip,_=>return Err(io::Error::new(io::ErrorKind::InvalidInput,"XDP requires IPv4 source"))};
                let dst_ip=match c.resolver.ip() {IpAddr::V4(ip)=>ip,_=>unreachable!()};
                Tx::Xdp(XdpPath{tx:xdp::Tx::open(&c,worker_id)?,src_ip,dst_ip,
                    src_port:local.port(),dst_port:c.resolver.port(),
                    src_mac:c.source_mac.unwrap(),dst_mac:c.next_hop_mac.unwrap()})
            }
            #[cfg(not(xdp))] {return Err(io::Error::new(io::ErrorKind::Unsupported,"binary was built without AF_XDP"));}
        }
        Backend::XdpFull=>{
            #[cfg(xdp_full)] {
                let local=sock.local_addr()?;
                let src_ip=match local.ip() {IpAddr::V4(ip)=>ip,_=>return Err(io::Error::new(io::ErrorKind::InvalidInput,"XDP requires IPv4 source"))};
                let dst_ip=match c.resolver.ip() {IpAddr::V4(ip)=>ip,_=>unreachable!()};
                let tx=xdp_full::Tx::open(c.iface.as_ref().unwrap(),c.queue,c.xdp_mode,
                    local.port(),dst_ip,c.resolver.port())?;
                Tx::XdpFull(XdpFullPath{tx,src_ip,dst_ip,src_port:local.port(),
                    dst_port:c.resolver.port(),src_mac:c.source_mac.unwrap(),
                    dst_mac:c.next_hop_mac.unwrap()})
            }
            #[cfg(not(xdp_full))] {return Err(io::Error::new(io::ErrorKind::Unsupported,"binary was built without full AF_XDP"));}
        }
    };
    let share=if c.rate==0 {0} else {
        c.rate/c.workers as u64+u64::from(worker_id<(c.rate%c.workers as u64) as usize)
    };
    if c.rate!=0 && share==0 {return Ok(());}
    let tick=if share==0 {Duration::ZERO}
        else {Duration::from_nanos((1_000_000_000+share-1)/share)};
    // Allow short batches at high requested rates. Without this headroom,
    // a sub-microsecond deadline flushes the AF_XDP ring after each frame.
    let burst=(share/1000).clamp(1,256) as u32;
    let lead=tick.saturating_mul(burst-1);
    let mut due=Instant::now();
    let mut pending:HashMap<u16,Pending>=HashMap::new();
    let mut deadlines:VecDeque<(Instant,u16)>=VecDeque::new();
    let mut ids=dns::IdGen::new();
    let mut id=ids.next();
    // A connected UDP socket reports an earlier ICMP unreachable on the next
    // send. That query was not sent; keep it and retry instead of aborting,
    // unless sends keep failing (e.g. no route at all).
    let mut refused_streak=0u32;
    let mut job:Option<u64>=None;
    let mut buf=[0u8;2048];
    let mut packet=Vec::with_capacity(512);
    let mut frame=Vec::with_capacity(1600);
    let mut send_name=String::with_capacity(256);
    let mut reply_name=String::with_capacity(256);
    let start=Instant::now();let mut progress=start;
    loop {
        // Drain replies before adding new work so the pending cap stays useful.
        let mut received=0;
        while !c.send_only && received<256 {
            match tx.recv(&sock,&mut buf) {
                Ok(Some(n))=>{
                    received+=1;
                    if n<2 {stats.bad.fetch_add(1,Ordering::Relaxed);
                        stats.rejected_reply.fetch_add(1,Ordering::Relaxed);continue;}
                    let rid=u16::from_be_bytes([buf[0],buf[1]]);
                    let Some(p)=pending.get(&rid) else {stats.bad.fetch_add(1,Ordering::Relaxed);
                        stats.unmatched_reply.fetch_add(1,Ordering::Relaxed);continue};
                    names.name_into(p.index,&mut reply_name);
                    if let Some(mut result)=dns::parse_reply_checked(&buf[..n],rid,&reply_name,c.require_aa) {
                        let index=p.index;pending.remove(&rid);
                        if result==Outcome::Truncated {
                            // The answer did not fit in UDP; TC alone proves nothing.
                            stats.truncated.fetch_add(1,Ordering::Relaxed);
                            if let Some(answer)=dns::tcp_query(c.resolver,&reply_name,
                                c.require_aa,c.timeout).filter(|a|*a!=Outcome::Truncated) {
                                stats.tcp_fallback.fetch_add(1,Ordering::Relaxed);
                                result=answer;
                            }
                        }
                        match result {
                            Outcome::Positive(answers)=>{
                                stats.positive.fetch_add(1,Ordering::Relaxed);
                                names.name_into(index,&mut reply_name);
                                if out.send(format!("{}\t{}",reply_name,answers.join(","))).is_err(){return Ok(());}
                            }
                            Outcome::NxDomain=>{stats.nxdomain.fetch_add(1,Ordering::Relaxed);}
                            Outcome::NoData=>{
                                stats.nodata.fetch_add(1,Ordering::Relaxed);
                                if out.send(format!("{}\tNODATA",reply_name)).is_err(){return Ok(());}
                            }
                            Outcome::Error(rcode)=>{
                                stats.other.fetch_add(1,Ordering::Relaxed);
                                match rcode {
                                    2=>{stats.servfail.fetch_add(1,Ordering::Relaxed);},
                                    5=>{stats.refused.fetch_add(1,Ordering::Relaxed);},
                                    _=>{},
                                }
                                if let Some(writer)=&errors {
                                    writer.send(format!("{reply_name}\tRCODE={rcode}"))
                                        .map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"errors writer closed"))?;
                                }
                            }
                            Outcome::Truncated=>{
                                if let Some(writer)=&errors {
                                    writer.send(format!("{reply_name}\tTC"))
                                        .map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"errors writer closed"))?;
                                }
                            }
                        }
                    } else {stats.bad.fetch_add(1,Ordering::Relaxed);
                        stats.rejected_reply.fetch_add(1,Ordering::Relaxed);}
                },
                Ok(None)=>break,
                Err(e) if matches!(e.raw_os_error(),Some(111|113|101|104))=>break,
                Err(e)=>return Err(e),
            }
        }
        let now=Instant::now();
        while !c.send_only {
            let Some(&(at,rid))=deadlines.front() else {break};
            if pending.get(&rid).map_or(true,|p|p.at!=at) {deadlines.pop_front();continue;}
            if now.duration_since(at)<c.timeout {break;}
            deadlines.pop_front();
            if let Some(p)=pending.remove(&rid) {
                stats.timeout.fetch_add(1,Ordering::Relaxed);
                if let Some(writer)=&errors {
                    names.name_into(p.index,&mut reply_name);
                    writer.send(format!("{reply_name}\tTIMEOUT"))
                        .map_err(|_|io::Error::new(io::ErrorKind::BrokenPipe,"errors writer closed"))?;
                }
            }
        }
        let batch_limit=if share==0 {64} else {
            let end=now.checked_add(lead).unwrap_or(now);
            if end<due {0} else {
                (end.duration_since(due).as_nanos()/tick.as_nanos()+1).min(64) as usize
            }
        };
        let mut batch=0;
        while batch<batch_limit && (c.send_only || pending.len()<c.inflight) {
            let idx=match job {Some(i)=>i,None=>next.fetch_add(1,Ordering::Relaxed)};
            if idx>=names.len(){job=Some(idx);break;}
            while pending.contains_key(&id) {id=ids.next();}
            names.query_into(idx,id,&mut packet,&mut send_name);
            if c.require_aa {packet[2]&=!1;} // No recursion requested from authoritative DNS.
            match tx.send(&sock,&packet,&mut frame) {
                Ok(())=>{
                    if !c.send_only {
                        let at=Instant::now();
                        pending.insert(id,Pending{index:idx,at});
                        deadlines.push_back((at,id));
                    }
                    stats.last_queued.fetch_max(idx,Ordering::Relaxed);
                    stats.sent.fetch_add(1,Ordering::Relaxed);
                    id=ids.next();job=None;batch+=1;refused_streak=0;
                },
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{job=Some(idx);break;},
                Err(e) if matches!(e.raw_os_error(),Some(111|113)) && refused_streak<64=>{
                    stats.send_error.fetch_add(1,Ordering::Relaxed);
                    refused_streak+=1;job=Some(idx);break;
                },
                Err(e)=>{stats.send_error.fetch_add(1,Ordering::Relaxed);return Err(e);},
            }
        }
        if share!=0 && batch>0 {
            due=due.checked_add(tick.saturating_mul(batch as u32))
                .unwrap_or_else(Instant::now);
            let done=Instant::now();
            if due<done {due=done;}
        }
        tx.flush()?;
        let async_errors=tx.take_async_errors();
        if async_errors>0 {stats.send_error.fetch_add(async_errors,Ordering::Relaxed);}
        if worker_id==0 && progress.elapsed()>=Duration::from_secs(1) {
            stats.print(start.elapsed(),&names);progress=Instant::now();
        }
        if c.send_only && (job.is_some_and(|index|index>=names.len()) ||
            (job.is_none() && next.load(Ordering::Relaxed)>=names.len())) {break;}
        if job.is_some_and(|index|index>=names.len()) && pending.is_empty(){break;}
        if job.is_none() && next.load(Ordering::Relaxed)>=names.len() && pending.is_empty(){break;}
        if batch==0 {
            let until=if share==0 {Duration::ZERO} else {
                let now=Instant::now();
                due.saturating_duration_since(now.checked_add(lead).unwrap_or(now))
            };
            if until>Duration::from_micros(200) {
                thread::sleep(until.min(Duration::from_millis(1))-Duration::from_micros(100));
            } else if until>Duration::ZERO {
                std::hint::spin_loop();
            } else {
                thread::sleep(Duration::from_micros(50));
            }
        }
    }
    tx.drain()?;
    let async_errors=tx.take_async_errors();
    if async_errors>0 {stats.send_error.fetch_add(async_errors,Ordering::Relaxed);}
    Ok(())
}

fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();
    if args.is_empty() || args[0]=="--help" || args[0]=="-h" {
        println!("{BANNER}\n\n{HELP}");return Ok(());
    }
    if args[0]=="--version" {println!("SubDNS 1.0.0");return Ok(());}
    if args[0]=="--recommend" {return recommend(&args[1..]);}
    if args[0]=="--probe-xdp" {
        let mut iface=None;let mut queue=0u32;let mut mode=XdpMode::Copy;
        let mut it=args[1..].iter();
        while let Some(key)=it.next() {
            let value=it.next().ok_or_else(||format!("{key} needs a value"))?;
            match key.as_str() {
                "--iface"=>iface=Some(value.as_str()),
                "--queue"=>queue=value.parse().map_err(|_|"invalid queue")?,
                "--xdp-mode"=>mode=match value.as_str() {
                    "copy"=>XdpMode::Copy,"zero"=>XdpMode::Zero,
                    _=>return Err("xdp-mode must be copy or zero".into())},
                _=>return Err(format!("unknown probe option {key}")),
            }
        }
        let iface=iface.ok_or("--iface is required for probe")?;
        #[cfg(xdp)] {
            let socket=xdp::Tx::probe(iface,queue,mode).map_err(|e|e.to_string())?;
            drop(socket);
            println!("AF_XDP {:?} mode available on {} queue {}",mode,iface,queue);
            return Ok(());
        }
        #[cfg(not(xdp))] {
            let _=(iface,queue,mode);
            return Err("binary was built without AF_XDP".into());
        }
    }
    let prepared=auto::prepare(args)?;
    if prepared.args.iter().any(|arg|arg=="--campaign-dir") {
        return campaign::run(&prepared.args);
    }
    let mut c=parse(prepared.args.clone())?;
    choose_backend(&mut c);
    let generated_errors=c.resolvers.is_some() && c.errors_output.is_none();
    if generated_errors {
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|e|e.to_string())?.as_millis();
        c.errors_output=Some(PathBuf::from(format!("{}-unresolved-{}-{}.tsv",
            c.domain,stamp,std::process::id())));
        eprintln!("unresolved output: {}",c.errors_output.as_ref().unwrap().display());
    }
    if let (Some(output),Some(errors))=(&c.output,&c.errors_output) {
        if same_file(output,errors) {
            return Err("--output and unresolved output need different paths".into());
        }
    }
    if c.mode==SourceMode::Wordlist && c.errors_output.as_deref().is_some_and(|path|same_file(path,&c.words)) {
        return Err("unresolved output must differ from the wordlist input".into());
    }
    if c.resolvers.is_none() && !c.workers_explicit && c.rate>0 && c.rate<10_000 {c.workers=1;}
    let names=make_input(&c)?;
    c.workers=c.workers.min(names.len().min(64) as usize);
    if c.rate!=0 {c.workers=c.workers.min(c.rate as usize);}
    eprintln!("candidates={} domain={} resolvers={} rate={} resolver_rate={} workers={} inflight={} backend={:?}",
        names.len(),c.domain,c.resolvers.as_ref().map_or_else(||c.resolver.to_string(),|v|v.len().to_string()),
        if c.rate==0 {"unpaced".into()} else {c.rate.to_string()},
        if c.resolvers.is_some(){c.resolver_rate.to_string()}else{"-".into()},
        c.workers,c.inflight,c.backend);
    let names=Arc::new(names);let c=Arc::new(c);
    let stats=Arc::new(Stats::default());let next=Arc::new(AtomicU64::new(0));
    let (sender,receiver)=mpsc::sync_channel::<String>(8192);
    let writer=if let Some(path)=&c.output {
        Box::new(File::create(path).map_err(|e|e.to_string())?) as Box<dyn Write+Send>
    } else {Box::new(io::stdout()) as Box<dyn Write+Send>};
    let output=thread::spawn(move ||write_stream(writer,receiver));
    let (errors_sender,errors_output)=if let Some(path)=&c.errors_output {
        let file=File::create(path).map_err(|e|e.to_string())?;
        let (sender,receiver)=mpsc::sync_channel::<String>(8192);
        let output=thread::spawn(move ||write_stream(file,receiver));
        (Some(sender),Some(output))
    } else {(None,None)};
    let start=Instant::now();let mut handles=Vec::new();
    let pool_result=if c.resolvers.is_some() {
        Some(pool::run(c.clone(),names.clone(),stats.clone(),sender.clone(),errors_sender.clone()))
    } else {
        for i in 0..c.workers {
            let (cfg,names,next,stats,sender)=(c.clone(),names.clone(),next.clone(),stats.clone(),sender.clone());
            let errors=errors_sender.clone();
            handles.push(thread::spawn(move||worker(i,cfg,names,next,stats,sender,errors)));
        }
        None
    };
    drop(sender);
    drop(errors_sender);
    let mut error=None;
    for h in handles {
        match h.join() {
            Ok(Ok(()))=>{},
            Ok(Err(e))=>error=Some(e.to_string()),
            Err(_)=>error=Some("worker panicked".into()),
        }
    }
    output.join().map_err(|_|"output thread panicked")?.map_err(|e|e.to_string())?;
    if let Some(output)=errors_output {
        output.join().map_err(|_|"errors output thread panicked")?
            .map_err(|e|e.to_string())?;
    }
    if pool_result.is_none() {stats.print(start.elapsed(),&names);}
    if let Some(e)=error {return Err(e);}
    if let Some(result)=pool_result {
        result?;
        let conclusive=stats.positive.load(Ordering::Relaxed)+
            stats.nxdomain.load(Ordering::Relaxed)+stats.nodata.load(Ordering::Relaxed);
        let unresolved=stats.unresolved.load(Ordering::Relaxed);
        if conclusive+unresolved!=names.len() {
            return Err(format!("pool lost candidates: conclusive={conclusive} unresolved={unresolved} total={}",names.len()));
        }
        if unresolved!=0 {
            return Err(format!("incomplete DNS coverage: {unresolved} names remain unresolved; see {}",
                c.errors_output.as_ref().unwrap().display()));
        }
        // A file named by the scanner itself is clutter when it stays empty.
        if generated_errors {
            let path=c.errors_output.as_ref().unwrap();
            if std::fs::metadata(path).is_ok_and(|meta|meta.len()==0) {
                let _=std::fs::remove_file(path);
            }
        }
        return Ok(());
    }
    if !c.send_only {
        let sent=stats.sent.load(Ordering::Relaxed);
        let timeout=stats.timeout.load(Ordering::Relaxed);
        let other=stats.other.load(Ordering::Relaxed);
        let truncated=stats.truncated.load(Ordering::Relaxed)
            .saturating_sub(stats.tcp_fallback.load(Ordering::Relaxed));
        if sent!=names.len() || timeout!=0 || other!=0 || truncated!=0 {
            return Err(format!("incomplete DNS coverage: sent={sent}/{} timeout={timeout} other={other} truncated={truncated}",names.len()));
        }
    }
    Ok(())
}
fn main() {
    if std::io::stderr().is_terminal() && !matches!(std::env::args().nth(1).as_deref(),
        None|Some("--help"|"-h"|"--version")) {
        eprintln!("{BANNER}");
    }
    if let Err(e)=run(){eprintln!("subdns: {e}");std::process::exit(2);}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn brand_banner_and_version() {
        assert!(BANNER.contains("SubDNS  v1.0"));
        assert!(HELP.starts_with("subdns "));
    }
    #[test] fn arguments() {
        let base=["--domain","example.test","--words","names.txt","--resolver","127.0.0.1:8053"];
        let c=parse(base.map(String::from)).unwrap();
        assert_eq!(c.resolver.port(),8053);
        assert!(parse(["--domain","bad..test","--words","x"].map(String::from)).is_err());
        assert!(parse(["--domain","example.test","--words","x","--rate","100000001"].map(String::from)).is_err());
        assert_eq!(parse(["--domain","example.test","--words","x","--rate","0"].map(String::from)).unwrap().rate,0);
        assert!(parse(["--domain","example.test","--words","x",
            "--response-mode","authoritative"].map(String::from)).unwrap().require_aa);
        assert!(parse(["--domain","example.test","--words","x",
            "--response-mode","other"].map(String::from)).is_err());
        assert_eq!(mac("00:11:22:ab:cd:ef").unwrap(),[0,17,34,171,205,239]);
    }
    fn temp_file(tag:&str,content:&[u8])->PathBuf {
        let path=env::temp_dir().join(format!("subdns-{tag}-{}-{}",std::process::id(),
            dns::random_u64()));
        std::fs::write(&path,content).unwrap();
        path
    }
    #[test] fn wordlist_keeps_apex_underscores_and_skips_bad_lines() {
        let path=temp_file("words",
            "\u{feff}www\nexample.test\nEXAMPLE.TEST.\n_dmarc\n*.bad\nok.example.test\tTIMEOUT\n\nwww\n".as_bytes());
        let names:Vec<_>=load_words(&path,"example.test").unwrap().into_iter().map(|j|j.name).collect();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(names,["www.example.test","example.test","_dmarc.example.test","ok.example.test"]);
    }
    #[test] fn resolver_list_accepts_a_byte_order_mark() {
        let path=temp_file("resolvers","\u{feff}127.0.0.1:53\n# note\n127.0.0.2\n".as_bytes());
        let list=load_resolvers(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(list.len(),2);
    }
    #[test] fn equivalent_paths_are_the_same_output() {
        let path=temp_file("same",b"");
        let dir=path.parent().unwrap();
        let dotted=dir.join(".").join(path.file_name().unwrap());
        assert!(same_file(&path,&dotted));
        assert!(!same_file(&path,&dir.join("subdns-some-other-file")));
        let missing=dir.join("subdns-not-created-yet.tsv");
        assert!(same_file(&missing,&dir.join(".").join("subdns-not-created-yet.tsv")));
        std::fs::remove_file(&path).unwrap();
        let args=|errors:&str|["--domain","example.test","--words","w.txt","--resolver","127.0.0.1",
            "--output","a.tsv","--errors-output",errors].map(String::from);
        assert!(parse(args("./a.tsv")).is_err());
        assert!(parse(args("b.tsv")).is_ok());
    }
}
