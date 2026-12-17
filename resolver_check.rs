//! Bounded Rust validator for plaintext recursive DNS endpoints.
#[allow(dead_code)]
mod dns;
use std::{
    collections::{HashMap,HashSet},
    env,fs,io::{BufRead,BufReader},
    net::{IpAddr,Ipv4Addr,SocketAddr,UdpSocket},
    path::{Path,PathBuf},
    sync::{atomic::{AtomicUsize,Ordering},Mutex},
    thread,
    time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};
use dns::Outcome;
const HELP:&str="subdns-resolver-check --input candidates.txt --output selected.txt [options]
  --pin PATH            Check and prioritize operator-published endpoints
  --all-output PATH     Save every endpoint that passes the selected checks
  --positive-name NAME  Positive control (default one.one.one.one for recursive mode)
  --expected-a IP       Require this A answer; may be repeated
  --target-domain NAME  Also require fresh answers for this zone
  --authoritative-zone NAME  Validate direct authoritative DNS for this zone
  --target-samples N    Fresh names per endpoint, 1..5 (default 2)
  --rate N              Endpoints checked per second, 1..1000 (default 20)
  --concurrency N       Maximum active checks, 1..256 (default 16)
  --timeout-ms N        Per-query timeout, 100..10000 (default 1000)
  --limit N             Selected endpoints, 1..128 (default 128)
  --max-per-16 N        IPv4 /16 or IPv6 /32 selection cap (default 4)
  --max-per-24 N        IPv4 /24 or IPv6 /48 selection cap (default 2)
  --ipv4-only           Select IPv4 for AF_XDP
  --allow-private       Include private/loopback endpoints for local tests";

struct Config {
    input:PathBuf,output:PathBuf,pin:Option<PathBuf>,all_output:Option<PathBuf>,
    positive:String,positive_set:bool,expected:Vec<String>,target:Option<String>,authoritative_zone:Option<String>,
    target_samples:usize,
    rate:u64,concurrency:usize,
    timeout:Duration,limit:usize,max_wide:usize,max_narrow:usize,
    ipv4_only:bool,allow_private:bool,
}
fn parse(args:Vec<String>)->Result<Config,String> {
    let mut input=None;let mut output=None;let mut pin=None;let mut all_output=None;
    let mut positive="one.one.one.one".to_owned();let mut expected=Vec::new();
    let mut target=None;let mut authoritative_zone=None;let mut target_samples=2;
    let mut positive_set=false;
    let mut rate=20;let mut concurrency=16;let mut timeout_ms=1000;
    let mut limit=128;let mut max_wide=4;let mut max_narrow=2;
    let mut ipv4_only=false;let mut allow_private=false;
    let mut i=0;
    while i<args.len() {
        let key=&args[i];
        if key=="--ipv4-only" {ipv4_only=true;i+=1;continue;}
        if key=="--allow-private" {allow_private=true;i+=1;continue;}
        let value=args.get(i+1).ok_or_else(||format!("{key} needs a value"))?;
        match key.as_str() {
            "--input"=>input=Some(PathBuf::from(value)),
            "--output"=>output=Some(PathBuf::from(value)),
            "--pin"=>pin=Some(PathBuf::from(value)),
            "--all-output"=>all_output=Some(PathBuf::from(value)),
            "--positive-name"=>{positive=value.to_ascii_lowercase();positive_set=true;},
            "--expected-a"=>expected.push(value.parse::<Ipv4Addr>()
                .map_err(|_|"invalid --expected-a IPv4 address")?.to_string()),
            "--target-domain"=>target=Some(value.trim_end_matches('.').to_ascii_lowercase()),
            "--authoritative-zone"=>authoritative_zone=Some(value.trim_end_matches('.').to_ascii_lowercase()),
            "--target-samples"=>target_samples=value.parse().map_err(|_|"invalid --target-samples")?,
            "--rate"=>rate=value.parse().map_err(|_|"invalid --rate")?,
            "--concurrency"=>concurrency=value.parse().map_err(|_|"invalid --concurrency")?,
            "--timeout-ms"=>timeout_ms=value.parse().map_err(|_|"invalid --timeout-ms")?,
            "--limit"=>limit=value.parse().map_err(|_|"invalid --limit")?,
            "--max-per-16"=>max_wide=value.parse().map_err(|_|"invalid --max-per-16")?,
            "--max-per-24"=>max_narrow=value.parse().map_err(|_|"invalid --max-per-24")?,
            _=>return Err(format!("unknown option {key}")),
        }
        i+=2;
    }
    let input=input.ok_or("--input is required")?;
    let output=output.ok_or("--output is required")?;
    if !dns::valid_labels(&positive) || target.as_deref().is_some_and(|name|!dns::valid_labels(name)) ||
       authoritative_zone.as_deref().is_some_and(|name|!dns::valid_labels(name)) {
        return Err("invalid control or target DNS name".into());
    }
    if let Some(zone)=&authoritative_zone {
        if target.is_some() {return Err("--authoritative-zone cannot be combined with --target-domain".into());}
        if positive_set != !expected.is_empty() {
            return Err("authoritative positive control requires both --positive-name and --expected-a".into());
        }
        if positive_set && positive!=*zone && !positive.ends_with(&format!(".{zone}")) {
            return Err("authoritative positive control must be under the selected zone".into());
        }
    }
    if !(1..=1000).contains(&rate) || !(1..=256).contains(&concurrency) ||
       !(100..=10000).contains(&timeout_ms) || !(1..=128).contains(&limit) ||
       !(1..=128).contains(&max_wide) || !(1..=128).contains(&max_narrow) ||
       !(1..=5).contains(&target_samples) {
        return Err("rate, concurrency, timeout, limit or prefix cap is out of range".into());
    }
    let canonical=|path:&Path|->Result<PathBuf,String> {
        if path.exists() {return fs::canonicalize(path).map_err(|e|e.to_string());}
        // Resolve the parent so ./out.txt and out.txt name the same file.
        let parent=path.parent().filter(|dir|!dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let file=path.file_name().ok_or_else(||format!("{}: not a file path",path.display()))?;
        Ok(fs::canonicalize(parent).map_err(|e|format!("{}: {e}",parent.display()))?.join(file))
    };
    let mut paths=HashSet::new();
    for path in [&input,&output].into_iter().chain(pin.iter()).chain(all_output.iter()) {
        if !paths.insert(canonical(path)?) {return Err("resolver checker paths must differ".into());}
    }
    Ok(Config{input,output,pin,all_output,positive,positive_set,expected,target,authoritative_zone,target_samples,rate,concurrency,
        timeout:Duration::from_millis(timeout_ms),limit,max_wide,max_narrow,
        ipv4_only,allow_private})
}
fn endpoint(text:&str)->Result<Option<SocketAddr>,String> {
    let text=text.trim_start_matches('\u{feff}').split('#').next().unwrap_or("").trim();
    if text.is_empty() {return Ok(None);}
    let addr=if let Ok(addr)=text.parse::<SocketAddr>() {addr}
        else if let Ok(ip)=text.parse::<IpAddr>() {SocketAddr::new(ip,53)}
        else {return Err(format!("invalid resolver endpoint: {text}"));};
    if addr.port()==0 {return Err("resolver port must be positive".into());}
    Ok(Some(addr))
}
fn public(ip:IpAddr)->bool {
    match ip {
        IpAddr::V4(ip)=>!ip.is_private() && !ip.is_loopback() && !ip.is_link_local() &&
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() &&
            !ip.is_documentation(),
        IpAddr::V6(ip)=>{
            let first=ip.segments()[0];
            first&0xfe00!=0xfc00 && first&0xffc0!=0xfe80 &&
                !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
        },
    }
}
fn load(path:&Path,c:&Config,seen:&mut HashSet<SocketAddr>,
    addresses:&mut Vec<SocketAddr>)->Result<(),String> {
    let reader=BufReader::new(fs::File::open(path).map_err(|e|format!("{}: {e}",path.display()))?);
    for (line_number,line) in reader.lines().enumerate() {
        let line=line.map_err(|e|e.to_string())?;
        let addr=endpoint(&line).map_err(|e|format!("{}:{}: {e}",path.display(),line_number+1))?;
        let Some(addr)=addr else {continue};
        if c.ipv4_only && !addr.is_ipv4() {continue;}
        if !c.allow_private && !public(addr.ip()) {continue;}
        if seen.insert(addr) {addresses.push(addr);}
    }
    Ok(())
}
fn ask(sock:&UdpSocket,name:&str,timeout:Duration,authoritative:bool)->Option<(Outcome,Duration)> {
    let id=dns::random_id();
    let mut packet=dns::query(name,id);
    if authoritative {packet[2]&=!1;}
    let start=Instant::now();
    sock.send(&packet).ok()?;
    let mut buffer=[0u8;2048];
    loop {
        let remaining=timeout.checked_sub(start.elapsed())?;
        sock.set_read_timeout(Some(remaining)).ok()?;
        let size=sock.recv(&mut buffer).ok()?;
        if let Some(answer)=dns::parse_reply_checked(&buffer[..size],id,name,authoritative) {
            let answer=if answer==Outcome::Truncated {
                dns::tcp_query(sock.peer_addr().ok()?,name,authoritative,
                    timeout.checked_sub(start.elapsed())?)?
            } else {answer};
            return Some((answer,start.elapsed()));
        }
    }
}
fn check(addr:SocketAddr,c:&Config,index:usize)->Option<Duration> {
    let bind=if addr.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
    let sock=UdpSocket::bind(bind).ok()?;
    sock.connect(addr).ok()?;
    if let Some(zone)=&c.authoritative_zone {
        let (apex,first)=ask(&sock,zone,c.timeout,true)?;
        if !matches!(apex,Outcome::Positive(_)|Outcome::NoData) {return None;}
        let mut total=first;
        if c.positive_set {
            let (answer,elapsed)=ask(&sock,&c.positive,c.timeout,true)?;
            let Outcome::Positive(records)=answer else {return None};
            if !records.iter().any(|record|c.expected.contains(record)) {return None;}
            total+=elapsed;
        }
        for sample in 0..c.target_samples {
            let stamp=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos();
            let name=format!("q{stamp:x}{index:x}{sample:x}.{zone}");
            if !dns::valid_labels(&name) {return None;}
            let (answer,elapsed)=ask(&sock,&name,c.timeout,true)?;
            if !matches!(answer,Outcome::Positive(_)|Outcome::NxDomain|Outcome::NoData) {
                return None;
            }
            total+=elapsed;
        }
        return Some(total);
    }
    let (answer,first)=ask(&sock,&c.positive,c.timeout,false)?;
    let Outcome::Positive(records)=answer else {return None};
    if !c.expected.is_empty() && !records.iter().any(|record|c.expected.contains(record)) {
        return None;
    }
    let stamp=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos();
    let negative=format!("x{stamp:x}{index:x}.invalid");
    let (answer,second)=ask(&sock,&negative,c.timeout,false)?;
    if answer!=Outcome::NxDomain {return None;}
    let mut total=first+second;
    if let Some(target)=&c.target {
        for sample in 0..c.target_samples {
            let stamp=SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_nanos();
            let name=format!("q{stamp:x}{index:x}{sample:x}.{target}");
            if !dns::valid_labels(&name) {return None;}
            let (answer,elapsed)=ask(&sock,&name,c.timeout,false)?;
            if !matches!(answer,Outcome::Positive(_)|Outcome::NxDomain|Outcome::NoData) {
                return None;
            }
            total+=elapsed;
        }
    }
    Some(total)
}
fn format_addr(addr:SocketAddr)->String {
    if addr.port()==53 {addr.ip().to_string()} else {addr.to_string()}
}
fn prefixes(addr:SocketAddr)->((u8,u128),(u8,u128)) {
    match addr.ip() {
        IpAddr::V4(ip)=>{
            let number=u32::from(ip);
            ((4,(number>>16) as u128),(4,(number>>8) as u128))
        }
        IpAddr::V6(ip)=>{
            let number=u128::from(ip);
            ((6,number>>96),(6,number>>80))
        }
    }
}
fn run()->Result<(),String> {
    let args:Vec<_>=env::args().skip(1).collect();
    if args.is_empty() || args[0]=="--help" {println!("{HELP}");return Ok(());}
    let c=parse(args)?;
    let mut seen=HashSet::new();let mut addresses=Vec::new();let mut pinned=HashSet::new();
    if let Some(path)=&c.pin {
        load(path,&c,&mut seen,&mut addresses)?;
        pinned.extend(addresses.iter().copied());
    }
    load(&c.input,&c,&mut seen,&mut addresses)?;
    if addresses.is_empty() {return Err("resolver candidate list is empty".into());}
    let next=AtomicUsize::new(0);let checked=AtomicUsize::new(0);
    let results=Mutex::new(Vec::<(Duration,SocketAddr)>::new());
    let due=Mutex::new(Instant::now());
    thread::scope(|scope| {
        for _ in 0..c.concurrency.min(addresses.len()) {
            let addresses=&addresses;let c=&c;let next=&next;let checked=&checked;
            let results=&results;let due=&due;
            scope.spawn(move||loop {
                let index=next.fetch_add(1,Ordering::Relaxed);
                let Some(&addr)=addresses.get(index) else {break};
                let scheduled={
                    let mut guard=due.lock().unwrap();
                    let scheduled=(*guard).max(Instant::now());
                    *guard=scheduled+Duration::from_secs_f64(1.0/c.rate as f64);
                    scheduled
                };
                thread::sleep(scheduled.saturating_duration_since(Instant::now()));
                if let Some(latency)=check(addr,c,index) {
                    results.lock().unwrap().push((latency,addr));
                }
                let number=checked.fetch_add(1,Ordering::Relaxed)+1;
                if number%1000==0 {
                    eprintln!("checked={number} responsive={}",results.lock().unwrap().len());
                }
            });
        }
    });
    let mut results=results.into_inner().unwrap();
    results.sort_by_key(|(latency,addr)|(*latency,*addr));
    if let Some(path)=&c.all_output {
        let content=results.iter().map(|(_,addr)|format!("{}\n",format_addr(*addr)))
            .collect::<String>();
        fs::write(path,content).map_err(|e|e.to_string())?;
    }
    let mut selected=Vec::new();let mut wide_counts=HashMap::new();let mut narrow_counts=HashMap::new();
    for pinned_pass in [true,false] {
        for (_,addr) in &results {
            if pinned.contains(addr)!=pinned_pass {continue;}
            let (wide,narrow)=prefixes(*addr);
            if !pinned_pass && (*wide_counts.get(&wide).unwrap_or(&0)>=c.max_wide ||
                *narrow_counts.get(&narrow).unwrap_or(&0)>=c.max_narrow) {continue;}
            selected.push(*addr);
            *wide_counts.entry(wide).or_insert(0usize)+=1;
            *narrow_counts.entry(narrow).or_insert(0usize)+=1;
            if selected.len()>=c.limit {break;}
        }
        if selected.len()>=c.limit {break;}
    }
    if selected.is_empty() {
        fs::write(&c.output,"").map_err(|e|e.to_string())?;
        return Err("no resolver passed the requested DNS controls".into());
    }
    let content=selected.iter().map(|addr|format!("{}\n",format_addr(*addr))).collect::<String>();
    fs::write(&c.output,content).map_err(|e|e.to_string())?;
    eprintln!("checked={} responsive={} selected={} pinned={} output={}",
        addresses.len(),results.len(),selected.len(),
        selected.iter().filter(|addr|pinned.contains(addr)).count(),c.output.display());
    Ok(())
}
fn main() {
    if let Err(error)=run() {eprintln!("subdns-resolver-check: {error}");std::process::exit(2);}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(extra:&[&str])->Vec<String> {
        ["--input","candidate-controls.txt","--output","selected-controls.txt",
            "--authoritative-zone","example.test"]
            .into_iter().chain(extra.iter().copied()).map(str::to_owned).collect()
    }

    #[test]
    fn authoritative_positive_control_requires_matching_name_and_address() {
        let valid=parse(args(&["--positive-name","known.example.test",
            "--expected-a","192.0.2.1"])).unwrap();
        assert!(valid.positive_set);
        assert_eq!(valid.expected,["192.0.2.1"]);
        assert!(parse(args(&["--positive-name","known.example.test"])).is_err());
        assert!(parse(args(&["--expected-a","192.0.2.1"])).is_err());
        assert!(parse(args(&["--positive-name","known.other.test",
            "--expected-a","192.0.2.1"])).is_err());
    }
}
