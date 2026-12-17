//! Domain-generic endpoint discovery and warm-start defaults for reply-aware scans.
use crate::{campaign,dns};
use std::{
    collections::HashSet,
    fs,
    net::{IpAddr,Ipv4Addr,Ipv6Addr,SocketAddr,UdpSocket},
    path::PathBuf,
    sync::{Mutex,OnceLock},
    thread,
    time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};

const BOOTSTRAP:&[&str]=&["1.1.1.1","8.8.8.8","9.9.9.10"];
const DISCOVERY_TIMEOUT:Duration=Duration::from_millis(700);
const AUTH_RECHECK_TIMEOUT:Duration=Duration::from_secs(2);
const SLOW_DISCOVERY_TIMEOUT:Duration=Duration::from_secs(3);

pub(crate) struct Prepared {pub args:Vec<String>,temporary:Option<PathBuf>}
impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(path)=&self.temporary {let _=fs::remove_file(path);}
    }
}
fn value<'a>(args:&'a [String],key:&str)->Option<&'a str> {
    let mut i=0;
    while i<args.len() {
        if args[i]=="--send-only" {i+=1;continue;}
        if args[i]==key {return args.get(i+1).map(String::as_str);}
        i+=2;
    }
    None
}
fn has(args:&[String],key:&str)->bool {value(args,key).is_some()}
fn add(args:&mut Vec<String>,key:&str,value:impl ToString) {
    if !has(args,key) {args.push(key.into());args.push(value.to_string());}
}
fn exchange(server:SocketAddr,name:&str,qtype:u16,timeout:Duration)->Option<(Vec<u8>,u16)> {
    let bind=if server.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
    let socket=UdpSocket::bind(bind).ok()?;
    socket.connect(server).ok()?;
    let mut buffer=[0u8;2048];
    for _attempt in 0..2u16 {
        let id=dns::random_id();
        let mut query=dns::query(name,id);
        let end=query.len();
        query[end-4..end-2].copy_from_slice(&qtype.to_be_bytes());
        if socket.send(&query).is_err(){continue;}
        let started=Instant::now();
        loop {
            let Some(remaining)=timeout.checked_sub(started.elapsed()) else {break};
            if socket.set_read_timeout(Some(remaining)).is_err(){break;}
            let Ok(size)=socket.recv(&mut buffer) else {break};
            if size>=4 && u16::from_be_bytes([buffer[0],buffer[1]])==id {
                // A truncated reply (e.g. a long NS set) is complete over TCP.
                if buffer[2]&0x02!=0 {
                    if let Some(full)=dns::tcp_exchange(server,&query,AUTH_RECHECK_TIMEOUT)
                        .filter(|full|full.len()>=2 && u16::from_be_bytes([full[0],full[1]])==id) {
                        return Some((full,id));
                    }
                }
                return Some((buffer[..size].to_vec(),id));
            }
        }
    }
    None
}
fn bootstrap_addr(ip:&str)->SocketAddr {
    SocketAddr::new(ip.parse().expect("static bootstrap IP"),53)
}
fn query_ns(server:SocketAddr,zone:&str,timeout:Duration)->Option<Vec<String>> {
    let (reply,id)=exchange(server,zone,2,timeout)?;
    dns::parse_ns_reply_checked(&reply,id,zone)
}
fn query_a(server:SocketAddr,name:&str,timeout:Duration)->Vec<Ipv4Addr> {
    let Some((reply,id))=exchange(server,name,1,timeout) else {return Vec::new()};
    let Some(dns::Outcome::Positive(records))=
        dns::parse_reply_checked(&reply,id,name,false) else {return Vec::new()};
    records.iter().filter_map(|record|record.parse::<Ipv4Addr>().ok()).collect()
}
fn ns_ipv4(bootstrap:&[SocketAddr],name:&str,timeout:Duration)->Vec<Ipv4Addr> {
    for &server in bootstrap {
        let resolved=query_a(server,name,timeout);
        if !resolved.is_empty() {return resolved;}
    }
    Vec::new()
}
fn ns_ipv4_for_campaign(bootstrap:&[SocketAddr],name:&str,timeout:Duration,
    for_campaign:bool)->Vec<Ipv4Addr> {
    let mut resolved=ns_ipv4(bootstrap,name,timeout);
    // Finding one working NS must not permanently omit a peer whose address
    // lookup happened to miss during this campaign startup.
    if resolved.is_empty() && for_campaign && timeout<SLOW_DISCOVERY_TIMEOUT {
        eprintln!("auto ns_address_retry={name} timeout_ms={}",
            SLOW_DISCOVERY_TIMEOUT.as_millis());
        resolved=ns_ipv4(bootstrap,name,SLOW_DISCOVERY_TIMEOUT);
    }
    resolved
}
fn query_aaaa(server:SocketAddr,name:&str,timeout:Duration)->Vec<Ipv6Addr> {
    let Some((reply,id))=exchange(server,name,28,timeout) else {return Vec::new()};
    dns::parse_aaaa_reply_checked(&reply,id,name).unwrap_or_default()
}
fn validate(addresses:&[SocketAddr],domain:&str,authoritative:bool,limit:usize,
    timeout:Duration)
    ->Vec<SocketAddr> {
    let mut selected=Vec::new();
    for chunk in addresses.chunks(16) {
        let good=Mutex::new(Vec::new());
        thread::scope(|scope| {
            for (index,&address) in chunk.iter().enumerate() {
                let good=&good;
                scope.spawn(move||{
                    if campaign::probe_target(address,domain,index,timeout,
                        authoritative,None) {
                        good.lock().unwrap().push((index,address));
                    }
                });
            }
        });
        let mut good=good.into_inner().unwrap();
        good.sort_by_key(|(index,_)|*index);
        selected.extend(good.into_iter().map(|(_,address)|address));
        if selected.len()>=limit {break;}
    }
    selected.truncate(limit);
    selected
}
fn system_resolvers(contents:&str)->Vec<SocketAddr> {
    contents.lines().filter_map(|line| {
        let mut fields=line.split_whitespace();
        (fields.next()?=="nameserver").then_some(())?;
        let ip=fields.next()?.parse::<IpAddr>().ok()?;
        Some(SocketAddr::new(ip,53))
    }).take(3).collect()
}
#[cfg(any(windows,test))]
fn literal_resolvers(contents:&str)->Vec<SocketAddr> {
    contents.lines().filter_map(|line|line.trim().parse::<IpAddr>().ok())
        .map(|ip|SocketAddr::new(ip,53)).take(3).collect()
}
#[cfg(any(target_os="macos",test))]
fn scutil_resolvers(contents:&str)->Vec<SocketAddr> {
    contents.lines().filter_map(|line| {
        let (key,value)=line.trim().split_once(':')?;
        key.trim().starts_with("nameserver[").then_some(())?;
        let ip=value.trim().parse::<IpAddr>().ok()?;
        Some(SocketAddr::new(ip,53))
    }).take(3).collect()
}
fn system_dns_servers()->Vec<SocketAddr> {
    static SERVERS:OnceLock<Vec<SocketAddr>>=OnceLock::new();
    SERVERS.get_or_init(|| {
        let mut servers=Vec::new();
        #[cfg(target_os="macos")]
        if let Ok(output)=std::process::Command::new("scutil").arg("--dns").output() {
            servers=scutil_resolvers(&String::from_utf8_lossy(&output.stdout));
        }
        #[cfg(windows)]
        if let Ok(output)=std::process::Command::new("powershell.exe")
            .args(["-NoProfile","-NonInteractive","-Command",
                "Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses }"])
            .output() {
            servers=literal_resolvers(&String::from_utf8_lossy(&output.stdout));
        }
        if servers.is_empty() {
            if let Ok(contents)=fs::read_to_string("/etc/resolv.conf") {
                servers=system_resolvers(&contents);
            }
        }
        servers
    }).clone()
}
fn bootstrap_servers()->Vec<SocketAddr> {
    let mut servers:Vec<_>=BOOTSTRAP.iter().map(|ip|bootstrap_addr(ip)).collect();
    for server in system_dns_servers() {
        if !servers.contains(&server) {servers.push(server);}
    }
    servers
}
fn authoritative(domain:&str,for_campaign:bool,timeout:Duration)->Vec<SocketAddr> {
    let labels:Vec<_>=domain.split('.').collect();
    if labels.len()<2 {return Vec::new();}
    let bootstrap=bootstrap_servers();
    for offset in 0..labels.len()-1 {
        let zone=labels[offset..].join(".");
        let mut names=Vec::new();
        for &server in &bootstrap {
            if let Some(found)=query_ns(server,&zone,timeout) {
                for name in found {
                    if !names.contains(&name) {names.push(name);}
                }
            }
            if !names.is_empty() {break;}
        }
        if names.is_empty(){
            eprintln!("auto discovery zone={zone} ns_names=0 candidate_ips=0 validated=0");
            continue;
        }
        let ns_count=names.len();
        let mut addresses=Vec::new();let mut seen=HashSet::new();
        for name in names.iter().take(16) {
            for ip in ns_ipv4_for_campaign(&bootstrap,name,timeout,for_campaign) {
                let addr=SocketAddr::new(IpAddr::V4(ip),53);
                if seen.insert(addr) {addresses.push(addr);}
            }
        }
        let mut good=validate(&addresses,domain,true,32,DISCOVERY_TIMEOUT);
        if good.len()<addresses.len().min(32) {
            let missed:Vec<_>=addresses.iter().copied()
                .filter(|address|!good.contains(address)).collect();
            good.extend(validate(&missed,domain,true,32-good.len(),
                AUTH_RECHECK_TIMEOUT.max(timeout)));
            good.sort_by_key(|address|addresses.iter().position(|candidate|
                candidate==address).unwrap_or(usize::MAX));
        }
        if good.is_empty() {
            let mut ipv6_addresses=Vec::new();
            for name in names.iter().take(16) {
                for &server in &bootstrap {
                    let resolved=query_aaaa(server,name,timeout);
                    if !resolved.is_empty() {
                        for ip in resolved {
                            let addr=SocketAddr::new(IpAddr::V6(ip),53);
                            if seen.insert(addr) {ipv6_addresses.push(addr);}
                        }
                        break;
                    }
                }
            }
            good=validate(&ipv6_addresses,domain,true,32,
                AUTH_RECHECK_TIMEOUT.max(timeout));
            addresses.extend(ipv6_addresses);
        }
        if !good.is_empty() {
            let validated_count=good.len();
            let retained=if for_campaign {
                let mut retained=good.clone();
                for &address in &addresses {
                    if retained.len()>=128 {break;}
                    if !retained.contains(&address) {retained.push(address);}
                }
                retained
            } else {good};
            eprintln!("auto delegated_zone={zone} ns_names={} candidate_ips={} validated={} retained={}",
                ns_count,addresses.len(),validated_count,retained.len());
            // A campaign preflights every saved endpoint again before each
            // chunk. Keep all delegated address candidates so a transient
            // discovery miss cannot remove one for the entire campaign.
            return retained;
        }
        eprintln!("auto discovery zone={zone} ns_names={ns_count} candidate_ips={} validated=0",
            addresses.len());
    }
    Vec::new()
}
fn recursive(domain:&str)->Vec<SocketAddr> {
    let mut addresses=Vec::new();let mut seen=HashSet::new();
    for address in bootstrap_servers().into_iter().skip(BOOTSTRAP.len()) {
        if seen.insert(address) {addresses.push(address);}
    }
    for line in include_str!("default-resolvers.txt").lines() {
        let candidate=line.split('#').next().unwrap_or("").trim();
        if let Ok(ip)=candidate.parse::<IpAddr>() {
            let addr=SocketAddr::new(ip,53);
            if seen.insert(addr) {addresses.push(addr);}
        }
    }
    let fast=validate(&addresses,domain,false,16,DISCOVERY_TIMEOUT);
    if !fast.is_empty() {fast}
    else {validate(&addresses,domain,false,16,SLOW_DISCOVERY_TIMEOUT)}
}

fn automatic_socket_fanout(authoritative:bool,mode:Option<&str>,endpoints:usize,
    xdp_requested:bool)->usize {
    if !authoritative || mode!=Some("exhaustive") || xdp_requested {return 1;}
    8.min(128/endpoints.max(1)).max(1)
}
fn cached(path:&PathBuf,domain:&str)->Result<Option<(Vec<SocketAddr>,bool)>,String> {
    if !path.exists(){return Ok(None)}
    let text=fs::read_to_string(path).map_err(|e|format!("{}: {e}",path.display()))?;
    let header=text.lines().next().unwrap_or("");
    let prefix=format!("# subdns-auto domain={domain} mode=");
    let mode=header.strip_prefix(&prefix)
        .ok_or_else(||format!("{} belongs to another domain or format",path.display()))?;
    let authoritative=match mode {"authoritative"=>true,"recursive"=>false,
        _=>return Err(format!("{} has an invalid mode",path.display()))};
    let addresses=crate::load_resolvers(path)?;
    Ok(Some((addresses,authoritative)))
}
fn save(path:&PathBuf,domain:&str,authoritative:bool,addresses:&[SocketAddr])
    ->Result<(),String> {
    let mode=if authoritative{"authoritative"}else{"recursive"};
    let mut text=format!("# subdns-auto domain={domain} mode={mode}\n");
    for address in addresses {text.push_str(&format!("{address}\n"));}
    fs::write(path,text).map_err(|e|format!("{}: {e}",path.display()))
}
pub(crate) fn prepare(mut args:Vec<String>)->Result<Prepared,String> {
    if has(&args,"--resolver") || has(&args,"--resolvers") {
        return Ok(Prepared{args,temporary:None});
    }
    if args.iter().any(|arg|arg=="--send-only") {
        return Err("--send-only requires an explicit --resolver".into());
    }
    let domain=value(&args,"--domain").ok_or("--domain is required")?
        .trim_end_matches('.').to_ascii_lowercase();
    if !dns::valid_labels(&domain) || !domain.contains('.') {
        return Err("auto DNS discovery requires a valid domain with two or more labels".into());
    }
    let dir=value(&args,"--campaign-dir").map(PathBuf::from);
    if dir.is_none() && has(&args,"--max-rate") {
        return Err("--max-rate requires --campaign-dir; use --recovery-ceiling for a direct scan".into());
    }
    // Discovery writes auto-resolvers.txt before campaign::run acquires its
    // lock. Hold the same lock while preparing so two starts cannot read or
    // overwrite a partially written resolver list in one campaign directory.
    let _discovery_lock=if let Some(dir)=&dir {
        fs::create_dir_all(dir).map_err(|e|format!("{}: {e}",dir.display()))?;
        Some(crate::campaign::lock_directory(dir)?)
    } else {None};
    let path=if let Some(dir)=&dir {
        dir.join("auto-resolvers.txt")
    } else {
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|e|e.to_string())?.as_nanos();
        std::env::temp_dir().join(format!("subdns-auto-{}-{stamp}.txt",std::process::id()))
    };
    let requested_mode=value(&args,"--response-mode").map(str::to_owned);
    let (addresses,authoritative)=if let Some(saved)=cached(&path,&domain)? {
        saved
    } else {
        let try_authoritative=requested_mode.as_deref()!=Some("recursive");
        let authoritative_addresses=if try_authoritative {
            let mut found=Vec::new();
            for attempt in 0..3 {
                let timeout=match attempt {
                    0=>DISCOVERY_TIMEOUT,
                    1=>AUTH_RECHECK_TIMEOUT,
                    _=>SLOW_DISCOVERY_TIMEOUT,
                };
                found=authoritative(&domain,dir.is_some(),timeout);
                if !found.is_empty() {break;}
                if attempt<2 {
                    eprintln!("auto authoritative discovery returned no validated endpoint; retrying");
                    thread::sleep(Duration::from_millis(150u64<<attempt));
                }
            }
            found
        } else {Vec::new()};
        if !authoritative_addresses.is_empty() {
            (authoritative_addresses,true)
        } else if requested_mode.as_deref()==Some("authoritative") {
            return Err(format!("no authoritative DNS endpoint validated for {domain}"));
        } else {
            let recursive_addresses=recursive(&domain);
            if recursive_addresses.is_empty() {
                return Err(format!("no default DNS endpoint validated for {domain}"));
            }
            (recursive_addresses,false)
        }
    };
    if requested_mode.as_deref().is_some_and(|mode|
        (mode=="authoritative")!=authoritative) {
        return Err("saved auto resolver mode differs from --response-mode".into());
    }
    if !path.exists(){save(&path,&domain,authoritative,&addresses)?;}
    let temporary=dir.is_none().then_some(path.clone());
    add(&mut args,"--resolvers",path.to_string_lossy());
    add(&mut args,"--response-mode",if authoritative{"authoritative"}else{"recursive"});
    add(&mut args,"--rate-control","adaptive");
    let count=addresses.len() as u64;
    let xdp_requested=has(&args,"--iface") ||
        matches!(value(&args,"--backend"),Some("xdp"|"xdp-full"));
    let socket_fanout=automatic_socket_fanout(authoritative,value(&args,"--mode"),
        addresses.len(),xdp_requested);
    add(&mut args,"--sockets-per-resolver",socket_fanout);
    let default_start=if authoritative {(count*500).clamp(500,6000)}
        else {(count*100).clamp(100,1000)};
    let default_ceiling=if authoritative {50_000} else {(count*500).min(4000).max(500)};
    let user_start=value(&args,"--rate").map(|value|value.parse::<u64>()
        .map_err(|_|"invalid --rate".to_owned())).transpose()?;
    let user_ceiling=value(&args,"--max-rate").map(|value|value.parse::<u64>()
        .map_err(|_|"invalid --max-rate".to_owned())).transpose()?;
    let ceiling=user_ceiling.or(user_start).unwrap_or(default_ceiling);
    let start=user_start.unwrap_or(default_start.min(ceiling));
    if start==0 || ceiling<start || ceiling>100_000_000 {
        return Err("auto mode requires 1 <= --rate <= --max-rate <= 100000000".into());
    }
    add(&mut args,"--rate",start);
    if dir.is_some() {
        add(&mut args,"--max-rate",ceiling);
        add(&mut args,"--min-rate",start.min(500));
        add(&mut args,"--chunk-size",500_000);
    } else {
        if value(&args,"--rate-control")!=Some("fixed") {
            add(&mut args,"--recovery-ceiling",ceiling);
        }
    }
    let per_rate=if authoritative {ceiling} else {ceiling.div_ceil(count).max(100)};
    add(&mut args,"--resolver-rate",per_rate);
    add(&mut args,"--inflight",8192);
    add(&mut args,"--max-attempts",4);
    add(&mut args,"--recv-buffer-bytes",4_194_304);
    eprintln!("auto dns_mode={} endpoints={} sockets_per_endpoint={} start_rate={} exploration_ceiling={} source={}",
        if authoritative{"authoritative"}else{"recursive"},addresses.len(),
        value(&args,"--sockets-per-resolver").unwrap_or("1"),start,ceiling,
        path.display());
    Ok(Prepared{args,temporary})
}

#[cfg(test)]
mod tests {
    use super::{automatic_socket_fanout,exchange,literal_resolvers,ns_ipv4_for_campaign,
        scutil_resolvers,system_resolvers};
    use std::{net::UdpSocket,thread,time::Duration};
    #[test]
    fn system_resolver_parser_ignores_other_directives() {
        let servers=system_resolvers("# generated\nsearch internal.test\nnameserver 127.0.0.53\n\
            nameserver 2001:db8::53 # comment\nnameserver malformed\n");
        assert_eq!(servers.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["127.0.0.53:53","[2001:db8::53]:53"]);
        assert_eq!(literal_resolvers("1.1.1.1\ninvalid\n2606:4700:4700::1111\n")
            .iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["1.1.1.1:53","[2606:4700:4700::1111]:53"]);
        assert_eq!(scutil_resolvers("resolver #1\n  nameserver[0] : 192.0.2.53\n\
            search domain[0] : example.test\n  nameserver[1] : 2001:db8::53\n")
            .iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["192.0.2.53:53","[2001:db8::53]:53"]);
    }
    #[test]
    fn discovery_exchange_accepts_a_slow_valid_reply() {
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();
        let address=server.local_addr().unwrap();
        let handler=thread::spawn(move||{
            server.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut packet=[0u8;512];
            let (len,peer)=server.recv_from(&mut packet).unwrap();
            thread::sleep(Duration::from_millis(900));
            packet[2]|=0x80;
            server.send_to(&packet[..len],peer).unwrap();
        });
        assert!(exchange(address,"example.test",2,Duration::from_secs(2)).is_some());
        handler.join().unwrap();
    }
    #[test]
    fn campaign_retries_a_missing_ns_address_even_after_other_names_resolve() {
        let server=UdpSocket::bind("127.0.0.1:0").unwrap();
        let address=server.local_addr().unwrap();
        let handler=thread::spawn(move||{
            server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut packet=[0u8;512];
            for request in 0..3 {
                let (len,peer)=server.recv_from(&mut packet).unwrap();
                if request<2 {continue;}
                let mut reply=packet[..len].to_vec();
                reply[2..12].copy_from_slice(&[0x81,0x80,0,1,0,1,0,0,0,0]);
                reply.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,10,0,0,8]);
                server.send_to(&reply,peer).unwrap();
            }
        });
        assert_eq!(ns_ipv4_for_campaign(&[address],"ns.example.test",
            Duration::from_millis(40),true),
            vec!["10.0.0.8".parse::<std::net::Ipv4Addr>().unwrap()]);
        handler.join().unwrap();
    }
    #[test]
    fn automatic_fanout_respects_backend_and_pool_limit() {
        assert_eq!(automatic_socket_fanout(true,Some("exhaustive"),6,false),8);
        assert_eq!(automatic_socket_fanout(true,Some("exhaustive"),64,false),2);
        assert_eq!(automatic_socket_fanout(true,Some("exhaustive"),128,false),1);
        assert_eq!(automatic_socket_fanout(false,Some("exhaustive"),6,false),1);
        assert_eq!(automatic_socket_fanout(true,Some("wordlist"),6,false),1);
        assert_eq!(automatic_socket_fanout(true,Some("exhaustive"),6,true),1);
    }
    #[cfg(any(unix,windows))]
    #[test]
    fn automatic_campaign_discovery_honors_the_campaign_lock() {
        let dir=std::env::temp_dir().join(format!(
            "subdns-auto-lock-{}-{:?}",std::process::id(),std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let guard=crate::campaign::lock_directory(&dir).unwrap();
        let args=vec!["--domain".into(),"example.test".into(),
            "--campaign-dir".into(),dir.to_string_lossy().into_owned()];
        let error=super::prepare(args).err().expect("a locked campaign must be refused");
        assert!(error.contains("already in use"),"{error}");
        drop(guard);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
