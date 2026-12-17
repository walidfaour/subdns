//! Resumable, bounded exhaustive scans using the Rust scanner as a child process.
use crate::{dns,make_input,parse,Config,Outcome,RateControlMode,SourceMode};
use std::{
    fs::{self,File,OpenOptions},
    io::{self,BufRead,BufReader,BufWriter,Read,Write},
    net::{Ipv4Addr,SocketAddr,UdpSocket},
    path::{Path,PathBuf},
    process::{Command,Stdio},
    sync::{atomic::{AtomicUsize,Ordering},Mutex},
    thread,
    time::{Duration,Instant,SystemTime,UNIX_EPOCH},
};
#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(unix)]
extern "C" {fn flock(fd:i32,operation:i32)->i32;}

pub(crate) fn lock_directory(dir:&Path)->Result<File,String> {
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        // A Windows handle with no sharing flags is released automatically
        // when the process exits, including after a crash.
        return OpenOptions::new().create(true).read(true).write(true)
            .share_mode(0).open(dir.join("campaign.lock")).map_err(|error| {
                if error.raw_os_error()==Some(32) {
                    "campaign directory is already in use".into()
                } else {error.to_string()}
            });
    }
    #[cfg(not(windows))] {
        let file=OpenOptions::new().create(true).read(true).write(true)
            .open(dir.join("campaign.lock")).map_err(|e|e.to_string())?;
        #[cfg(unix)]
        if unsafe{flock(file.as_raw_fd(),2|4)}!=0 {
            return Err("campaign directory is already in use".into());
        }
        Ok(file)
    }
}

fn running_executable()->Result<PathBuf,String> {
    // The path returned by current_exe can become " (deleted)" after an
    // atomic upgrade. Linux's procfs link still refers to this process's
    // original executable inode, so child chunks use the pinned build.
    #[cfg(target_os="linux")]
    {Ok(PathBuf::from("/proc/self/exe"))}
    #[cfg(not(target_os="linux"))]
    {std::env::current_exe().map_err(|e|e.to_string())}
}

struct Options {
    dir:PathBuf,chunk_size:u64,min_rate:u64,max_rate:Option<u64>,
    range_start:u64,range_count:Option<u64>,
    base:Vec<String>,resolver_rate_explicit:bool,control:Option<(String,Ipv4Addr)>,
}
struct State {range_start:u64,next:u64,rate:u64,unresolved:u64,hold:u8}
#[derive(Default)]
struct ResultStats {sent:u64,retries:u64,timeout:u64,unresolved:u64,conclusive:u64,
    positive:u64,nxdomain:u64,nodata:u64,invalid_reply:u64,send_error:u64,
    elapsed:f64,pre_tail_rate:f64,final_rate:u64,rate_cuts:u64}

fn next_rate(rate:u64,min_rate:u64,max_rate:u64,count:u64,stats:&ResultStats)->u64 {
    let retry_ratio=stats.retries as f64/count as f64;
    let productive_rate=stats.conclusive as f64/stats.elapsed.max(0.001);
    if stats.unresolved>0 || retry_ratio>0.005 ||
       (stats.timeout>=3 && count>=1000 && productive_rate<rate as f64*0.5) {
        ((rate as f64*0.7) as u64).max(min_rate)
    } else if retry_ratio<0.002 && productive_rate>rate as f64*0.6 {
        (rate+rate.div_ceil(4)).min(max_rate)
    } else {rate}
}
fn update_rate_after_chunk(state:&mut State,requested:u64,min_rate:u64,
    max_rate:u64,count:u64,stats:&ResultStats) {
    let realized=stats.final_rate.min(max_rate).max(min_rate);
    let suggested=next_rate(realized,min_rate,max_rate,count,stats);
    if stats.unresolved>0 {
        state.rate=((requested.min(realized) as f64*0.7) as u64).max(min_rate);
        state.hold=3;
    } else if suggested<realized && realized>=requested {
        // A clean-looking final rate can hide excessive retries across a
        // chunk even if an earlier in-chunk cut recovered. Apply the measured
        // backoff before carrying its recovered rate into the next chunk.
        state.rate=suggested;
        state.hold=3;
    } else if realized>requested {
        // The controller recovered above the chunk's cautious starting rate.
        // Start the next chunk at the measured final rate instead of ramping
        // from the old checkpoint rate again.
        state.rate=realized;
        state.hold=if stats.rate_cuts>0 {3} else {0};
    } else if realized<requested {
        let retry_ratio=stats.retries as f64/count as f64;
        let productive=stats.conclusive as f64/stats.elapsed.max(0.001);
        if stats.unresolved==0 && retry_ratio<0.005 &&
            productive>=requested as f64*0.85 {
            // A cut while draining the last few slow replies says little
            // about the rate that completed almost the entire chunk.
            state.rate=requested;
        } else {state.rate=realized;}
        state.hold=3;
    } else if stats.rate_cuts>0 && stats.unresolved==0 {
        // The in-chunk controller already reacted to the failure and recovered
        // to the requested rate. Do not charge the same old burst twice.
        state.rate=requested;state.hold=3;
    } else if suggested<requested {
        state.rate=suggested;state.hold=3;
    } else if state.hold>0 {
        state.rate=requested;state.hold-=1;
    } else {
        state.rate=suggested;
    }
    // A chunk can recover well above its cautious starting rate and then cut
    // while draining its last replies. If it finishes at the starting rate,
    // use its measured completed-answer rate to avoid a slow warm-up on every
    // following chunk. Keep a margin and require few retries.
    let retry_ratio=stats.retries as f64/count as f64;
    let productive=stats.conclusive as f64/stats.elapsed.max(0.001);
    if stats.unresolved==0 && stats.rate_cuts>0 && retry_ratio<0.005 &&
        productive>requested as f64*1.25 {
        let measured_start=(productive*0.9) as u64;
        state.rate=state.rate.max(measured_start.min(max_rate));
    }
    // For a long chunk, total completed answers are a better capacity signal
    // than a nominal token rate that may have been hidden by the inflight cap.
    // Keep headroom, then let the next chunk probe upward from real evidence.
    if count>=10_000 && stats.elapsed>=30.0 {
        let measured_cap=((productive.max(stats.pre_tail_rate)*1.5).ceil() as u64)
            .max(min_rate).min(max_rate);
        if state.rate>measured_cap {
            state.rate=measured_cap;
            state.hold=3;
        }
    }
}

fn option_args(args:&[String])->Result<Options,String> {
    let mut dir=None;let mut chunk_size=20_000;let mut min_rate=100;
    let mut max_rate=None;let mut base=Vec::new();let mut resolver_rate_explicit=false;
    let mut range_start=0;let mut range_count=None;
    let mut control_name=None;let mut control_address=None;
    let mut seen=std::collections::HashSet::new();
    let mut i=0;
    while i<args.len() {
        let key=&args[i];
        if !seen.insert(key.clone()) {return Err(format!("duplicate option {key}"));}
        if key=="--send-only" {return Err("campaign mode requires DNS replies".into());}
        let value=args.get(i+1).ok_or_else(||format!("{key} needs a value"))?;
        match key.as_str() {
            "--campaign-dir"=>dir=Some(PathBuf::from(value)),
            "--chunk-size"=>chunk_size=value.parse().map_err(|_|"invalid --chunk-size")?,
            "--start"=>range_start=value.parse().map_err(|_|"invalid --start")?,
            "--count"=>range_count=Some(value.parse().map_err(|_|"invalid --count")?),
            "--min-rate"=>min_rate=value.parse().map_err(|_|"invalid --min-rate")?,
            "--max-rate"=>max_rate=Some(value.parse().map_err(|_|"invalid --max-rate")?),
            "--recovery-ceiling"=>return Err("use --max-rate in campaign mode".into()),
            "--control-name"=>control_name=Some(value.trim_end_matches('.').to_ascii_lowercase()),
            "--control-address"=>control_address=Some(value.parse::<Ipv4Addr>()
                .map_err(|_|"invalid --control-address; expected an IPv4 address")?),
            "--output"|"--errors-output"=>
                return Err(format!("{key} is managed by --campaign-dir")),
            _=>{
                if key=="--resolver-rate" {resolver_rate_explicit=true;}
                base.push(key.clone());base.push(value.clone());
            }
        }
        i+=2;
    }
    let dir=dir.ok_or("--campaign-dir is required")?;
    if chunk_size==0 || min_rate==0 || range_count==Some(0) {
        return Err("--chunk-size, --min-rate and --count must be positive".into());
    }
    let control=match (control_name,control_address) {
        (Some(name),Some(address))=>Some((name,address)),
        (None,None)=>None,
        _=>return Err("--control-name and --control-address must be supplied together".into()),
    };
    Ok(Options{dir,chunk_size,min_rate,max_rate,range_start,range_count,
        base,resolver_rate_explicit,control})
}

fn hash(bytes:&[u8])->u64 {
    let mut value=0xcbf29ce484222325u64;
    for &byte in bytes {value=(value^u64::from(byte)).wrapping_mul(0x100000001b3);}
    value
}
fn file_hash(path:&Path)->Result<u64,String> {
    let mut file=File::open(path).map_err(|e|format!("{}: {e}",path.display()))?;
    let mut buffer=[0u8;65536];
    let mut value=0xcbf29ce484222325u64;
    loop {
        let count=file.read(&mut buffer).map_err(|e|format!("{}: {e}",path.display()))?;
        if count==0 {break;}
        for &byte in &buffer[..count] {
            value=(value^u64::from(byte)).wrapping_mul(0x100000001b3);
        }
    }
    Ok(value)
}
fn completion_marker(dir:&Path,id:u64,total:u64)->Result<String,String> {
    let hits=file_hash(&dir.join("hits.tsv"))?;
    let unresolved=dir.join("unresolved.tsv");
    if fs::metadata(&unresolved).map_err(|e|format!("{}: {e}",unresolved.display()))?.len()!=0 {
        return Err("completed campaign still has unresolved names".into());
    }
    let errors=file_hash(&unresolved)?;
    Ok(format!("{id:016x}\n{total}\nhits={hits:016x}\nunresolved={errors:016x}\n"))
}
fn count_lines(path:&Path)->Result<u64,String> {
    let file=File::open(path).map_err(|e|format!("{}: {e}",path.display()))?;
    BufReader::new(file).lines().try_fold(0u64,|total,line| {
        line.map_err(|e|format!("{}: {e}",path.display()))?;
        Ok(total+1)
    })
}
fn event(dir:&Path,kind:&str,start:u64,rate:u64,detail:u64)->Result<(),String> {
    let millis=SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|e|e.to_string())?.as_millis();
    let mut file=OpenOptions::new().create(true).append(true)
        .open(dir.join("campaign.events.tsv")).map_err(|e|e.to_string())?;
    writeln!(file,"{millis}\t{kind}\t{start}\t{rate}\t{detail}")
        .map_err(|e|e.to_string())
}
fn fingerprint(options:&Options,c:&Config,total:u64,resolver_bytes:&[u8],max_rate:u64)->u64 {
    let mut description=format!("{:?}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}|{}",
        options.base,c.domain,c.min_length,c.max_length.unwrap(),c.charset,
        c.backend,total,options.chunk_size,options.min_rate,max_rate,c.resolver_rate,
        c.resolver_inflight);
    // Preserve the fingerprint of existing whole-space campaigns.
    if options.range_start!=0 || options.range_count.is_some() {
        description.push_str(&format!("|range={}:{}",options.range_start,total));
    }
    if let Some((name,address))=&options.control {
        hash(&[description.as_bytes(),resolver_bytes,b"|positive-control|",
            name.as_bytes(),b"|",address.to_string().as_bytes()].concat())
    } else {hash(&[description.as_bytes(),resolver_bytes].concat())}
}
fn save_state(path:&Path,id:u64,total:u64,state:&State)->Result<(),String> {
    let temp=path.with_extension("tmp");
    fs::write(&temp,format!("subdns-campaign-v1\nid={id:016x}\ntotal={total}\nstart={}\nnext={}\nrate={}\nunresolved={}\nhold={}\n",
        state.range_start,state.next,state.rate,state.unresolved,state.hold))
        .map_err(|e|e.to_string())?;
    fs::rename(&temp,path).map_err(|e|e.to_string())
}
fn load_state(path:&Path,id:u64,total:u64)->Result<State,String> {
    let content=fs::read_to_string(path).map_err(|e|e.to_string())?;
    if !content.starts_with("subdns-campaign-v1\n") {
        return Err("unsupported campaign state format".into());
    }
    let fields:std::collections::HashMap<_,_>=content.lines()
        .filter_map(|line|line.split_once('=')).collect();
    let expected_id=format!("{id:016x}");
    let expected_total=total.to_string();
    if fields.get("id").copied()!=Some(expected_id.as_str()) ||
       fields.get("total").copied()!=Some(expected_total.as_str()) {
        return Err("campaign settings or resolver list changed; use a new campaign directory".into());
    }
    let parse_field=|key|->Result<u64,String> {
        fields.get(key).ok_or_else(||format!("missing campaign state field {key}"))?
            .parse().map_err(|_|format!("invalid campaign state field {key}"))
    };
    let state=State{range_start:fields.get("start").map(|value|value.parse::<u64>()
        .map_err(|_|"invalid campaign state field start".to_owned()))
        .transpose()?.unwrap_or(0),
        next:parse_field("next")?,rate:parse_field("rate")?,
        unresolved:parse_field("unresolved")?,
        hold:fields.get("hold").map(|value|value.parse::<u8>()
            .map_err(|_|"invalid campaign state field hold".to_owned()))
            .transpose()?.unwrap_or(0)};
    if state.next>total || state.rate==0 || state.hold>20 {
        return Err("invalid campaign position, rate or hold".into());
    }
    Ok(state)
}
fn unresolved_entries(path:&Path)->Result<Vec<(String,String)>,String> {
    let text=fs::read_to_string(path).map_err(|e|format!("{}: {e}",path.display()))?;
    Ok(text.lines().filter(|line|!line.is_empty()).map(|line|{
        let mut fields=line.split('\t');
        (fields.next().unwrap_or("").to_owned(),fields.next().unwrap_or("").to_owned())
    }).collect())
}
// Names left by the most recent failed attempt at this chunk, if any. Such a
// file survives a restart, so a bounded run that is repeated also counts.
fn previous_unresolved(dir:&Path,stem:&str)->Result<Option<Vec<String>>,String> {
    let prefix=format!("{stem}-unresolved-");
    let mut latest:Option<(u128,PathBuf)>=None;
    for entry in fs::read_dir(dir).map_err(|e|e.to_string())? {
        let entry=entry.map_err(|e|e.to_string())?;
        let file=entry.file_name().to_string_lossy().into_owned();
        let Some(stamp)=file.strip_prefix(&prefix)
            .and_then(|rest|rest.strip_suffix(".unresolved.tsv"))
            .and_then(|stamp|stamp.parse::<u128>().ok()) else {continue};
        if latest.as_ref().map_or(true,|(best,_)|stamp>*best) {latest=Some((stamp,entry.path()));}
    }
    let Some((_,path))=latest else {return Ok(None)};
    let mut names:Vec<String>=unresolved_entries(&path)?.into_iter().map(|(name,_)|name).collect();
    names.sort_unstable();
    Ok(Some(names))
}
// Repeating a whole chunk cannot fix a name that fails on a working path: a
// lame delegation or DNSSEC failure SERVFAILs forever. Such names are a small
// minority of a chunk whose other names resolved. They qualify when the
// server answered with an error, or when the same set survived a previous
// full attempt. A path outage fails broadly and keeps the old behavior.
fn name_specific(stuck:&[(String,String)],previous:Option<&[String]>,count:u64,conclusive:u64)->bool {
    let failed=stuck.len() as u64;
    if failed==0 || conclusive==0 || failed.saturating_mul(10)>count {return false;}
    if stuck.iter().all(|(_,reason)|reason.starts_with("RCODE=") || reason=="TC") {return true;}
    let mut names:Vec<&str>=stuck.iter().map(|(name,_)|name.as_str()).collect();
    names.sort_unstable();
    previous.is_some_and(|previous|previous.iter().map(String::as_str).eq(names.iter().copied()))
}
fn stalled(log:&Path)->bool {
    fs::read_to_string(log).is_ok_and(|content|
        content.contains("no conclusive DNS reply"))
}
fn backoff(state:&mut State,min_rate:u64) {
    state.rate=(state.rate/2).max(min_rate);
    state.hold=8;
}
fn recovery_delay(attempt:u32)->Duration {
    Duration::from_secs(10u64<<attempt.saturating_sub(1).min(5))
}
fn field(line:&str,key:&str)->Option<u64> {
    line.split_whitespace().filter_map(|item|item.split_once('='))
        .find_map(|(name,value)|(name==key).then(||value.parse().ok()).flatten())
}
fn elapsed(line:&str)->Option<f64> {
    line.split_whitespace().find_map(|item| {
        let (key,value)=item.split_once('=')?;
        (key=="elapsed").then(||value.trim_end_matches('s').parse().ok()).flatten()
    })
}
fn run_chunk(args:&[String],start:u64,count:u64,rate:u64,per_rate:u64,
    recovery_ceiling:Option<u64>,
    output:&Path,errors:&Path,log:&Path)->Result<ResultStats,String> {
    let mut command=Command::new(running_executable()?);
    command.args(args).args(["--start",&start.to_string(),"--count",&count.to_string(),
        "--rate",&rate.to_string(),"--resolver-rate",&per_rate.to_string(),
        "--output",&output.to_string_lossy(),"--errors-output",&errors.to_string_lossy()])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    if let Some(ceiling)=recovery_ceiling {
        command.args(["--recovery-ceiling",&ceiling.to_string()]);
    }
    let mut child=command.spawn().map_err(|e|e.to_string())?;
    let stderr=child.stderr.take().ok_or("scanner stderr is unavailable")?;
    let mut log_file=BufWriter::new(File::create(log).map_err(|e|e.to_string())?);
    let mut last_progress=None;let mut last_pool=None;let mut last_print=0u64;
    let mut pre_tail_rate=0.0;
    for line in BufReader::new(stderr).lines() {
        let line=line.map_err(|e|e.to_string())?;
        writeln!(log_file,"{line}").map_err(|e|e.to_string())?;
        if line.starts_with("elapsed=") {
            if let Some(seconds)=elapsed(&line) {
                let covered=field(&line,"positive").and_then(|positive|
                    field(&line,"nxdomain").and_then(|nxdomain|
                        field(&line,"nodata").map(|nodata|
                            positive.saturating_add(nxdomain).saturating_add(nodata))));
                if let Some(covered)=covered {
                    if covered>=count/2 && u128::from(covered)*10<=u128::from(count)*9 &&
                        seconds>0.0 {
                        pre_tail_rate=covered as f64/seconds;
                    }
                }
                if seconds as u64>=last_print+10 {
                    eprintln!("chunk_start={start} {line}");
                    last_print=seconds as u64;
                }
            }
            last_progress=Some(line);
        } else if line.starts_with("pool conclusive=") {
            last_pool=Some(line);
        }
    }
    log_file.flush().map_err(|e|e.to_string())?;
    let status=child.wait().map_err(|e|e.to_string())?;
    let line=last_progress.ok_or_else(||format!("scanner produced no final progress; see {}",log.display()))?;
    let number=|key|field(&line,key).ok_or_else(||format!("missing {key} in {}",log.display()));
    let positive=number("positive")?;
    let conclusive=positive+number("nxdomain")?+number("nodata")?;
    let unresolved=number("unresolved")?;
    if conclusive+unresolved!=count {
        return Err(format!("chunk {start} incomplete: {conclusive} conclusive, {unresolved} unresolved of {count}; see {}",log.display()));
    }
    if status.code()!=Some(if unresolved==0 {0}else{2}) {
        return Err(format!("chunk {start} scanner exit {:?} disagrees with unresolved={unresolved}; see {}",
            status.code(),log.display()));
    }
    let hit_lines=count_lines(output)?;
    let expected_hits=positive+number("nodata")?;
    if hit_lines!=expected_hits {
        return Err(format!("chunk {start} hits file has {hit_lines} names, expected {expected_hits}"));
    }
    let error_lines=count_lines(errors)?;
    if error_lines!=unresolved {
        return Err(format!("chunk {start} unresolved file has {error_lines} names, expected {unresolved}"));
    }
    let result=ResultStats{sent:number("sent")?,retries:number("retries")?,
        timeout:number("timeout")?,unresolved,conclusive,
        positive,nxdomain:number("nxdomain")?,nodata:number("nodata")?,
        invalid_reply:number("invalid_reply")?,send_error:number("send_error")?,
        elapsed:elapsed(&line).ok_or("missing elapsed in final progress")?,pre_tail_rate,
        final_rate:last_pool.as_deref().and_then(|line|field(line,"global_rate")).unwrap_or(rate),
        rate_cuts:last_pool.as_deref().and_then(|line|field(line,"global_cuts")).unwrap_or(0)};
    eprintln!("chunk_start={start} count={count} conclusive={} unresolved={} sent={} retries={} timeout={} elapsed={:.2}s pre_tail_pps={:.0} final_rate={} global_cuts={}",
        result.conclusive,result.unresolved,result.sent,result.retries,result.timeout,result.elapsed,
        result.pre_tail_rate,result.final_rate,result.rate_cuts);
    Ok(result)
}
fn append_file(writer:&mut BufWriter<File>,path:&Path)->Result<u64,String> {
    let input=File::open(path).map_err(|e|e.to_string())?;
    io::copy(&mut BufReader::new(input),writer).map_err(|e|e.to_string())
}
fn merge(dir:&Path,total:u64,chunk_size:u64,range_start:u64)->Result<(),String> {
    for suffix in ["hits","unresolved"] {
        let temp=dir.join(format!("{suffix}.partial.tsv"));
        let target=dir.join(format!("{suffix}.tsv"));
        let mut output=BufWriter::new(File::create(&temp).map_err(|e|e.to_string())?);
        let mut offset=0;
        while offset<total {
            let file=dir.join(format!("chunk-{:012}-{suffix}.tsv",range_start+offset));
            append_file(&mut output,&file)?;
            offset+=chunk_size.min(total-offset);
        }
        output.flush().map_err(|e|e.to_string())?;
        fs::rename(&temp,&target).map_err(|e|e.to_string())?;
    }
    Ok(())
}
fn replay_arguments(base:&[String],words:&Path)->Vec<String> {
    let mut args=Vec::new();
    for pair in base.chunks_exact(2) {
        if !matches!(pair[0].as_str(),"--mode"|"--min-length"|"--max-length"|
            "--charset"|"--characters"|"--pattern"|"--sockets-per-resolver") {
            args.extend_from_slice(pair);
        }
    }
    args.push("--words".into());
    args.push(words.to_string_lossy().into_owned());
    args.push("--sockets-per-resolver".into());
    args.push("1".into());
    args
}

fn repair_chunk(c:&Config,options:&Options,child_args:&[String],stem:&str,
    start:u64,count:u64,hits:&Path,errors:&Path,log:&Path,mut stats:ResultStats)
    ->Result<ResultStats,String> {
    let original_unresolved=stats.unresolved;
    let mut input=errors.to_path_buf();
    for round in 1..=3 {
        if stats.unresolved==0 {break;}
        let active=target_resolvers(c,options.control.as_ref());
        if active.is_empty() {
            eprintln!("campaign repair_path_unavailable start={start} remaining={}",
                stats.unresolved);
            break;
        }
        let active_path=options.dir.join("active-resolvers.txt");
        fs::write(&active_path,active.iter().map(|addr|format!("{addr}\n"))
            .collect::<String>()).map_err(|e|e.to_string())?;
        let active_args=select_resolvers(child_args,&active_path);
        let args=replay_arguments(&active_args,&input);
        let prefix=options.dir.join(format!("{stem}-repair-{round}"));
        let repair_hits=prefix.with_extension("hits.tsv");
        let repair_errors=prefix.with_extension("unresolved.tsv");
        let repair_log=prefix.with_extension("log");
        let repair_rate=100u64;
        let per_rate=if options.resolver_rate_explicit {
            repair_rate.min(c.resolver_rate)
        } else {repair_rate};
        event(&options.dir,"repair_start",start,repair_rate,stats.unresolved)?;
        eprintln!("campaign repair_start={start} round={round} remaining={} rate={repair_rate}",
            stats.unresolved);
        let repair=match run_chunk(&args,0,stats.unresolved,repair_rate,per_rate,None,
            &repair_hits,&repair_errors,&repair_log) {
            Ok(result)=>result,
            Err(error) if stalled(&repair_log)=>{
                eprintln!("campaign repair_stalled={start} round={round} error={error}");
                break;
            }
            Err(error)=>return Err(error),
        };
        let mut target=OpenOptions::new().append(true).open(hits)
            .map_err(|e|e.to_string())?;
        io::copy(&mut File::open(&repair_hits).map_err(|e|e.to_string())?,&mut target)
            .map_err(|e|e.to_string())?;
        stats.sent+=repair.sent;
        // Every repair attempt repeats a candidate from the original chunk.
        stats.retries+=repair.sent;
        stats.timeout+=repair.timeout;
        stats.conclusive+=repair.conclusive;
        stats.positive+=repair.positive;
        stats.nxdomain+=repair.nxdomain;
        stats.nodata+=repair.nodata;
        stats.invalid_reply+=repair.invalid_reply;
        stats.send_error+=repair.send_error;
        stats.elapsed+=repair.elapsed;
        stats.unresolved=repair.unresolved;
        stats.rate_cuts+=repair.rate_cuts;
        input=repair_errors;
        event(&options.dir,"repair_end",start,repair_rate,stats.unresolved)?;
        eprintln!("campaign repair_end={start} round={round} remaining={}",stats.unresolved);
    }
    let repaired=input!=errors;
    if repaired {
        fs::copy(&input,errors).map_err(|e|e.to_string())?;
    }
    if stats.conclusive+stats.unresolved!=count {
        return Err(format!("chunk {start} repair accounting mismatch"));
    }
    if repaired {
        // The audit uses the first chunk header and the last progress line.
        // Keep the original scan plus sidecar repair logs and append their
        // combined counters as the chunk's final progress line. A chunk can
        // now commit with name-specific failures, so write it either way.
        let mut output=OpenOptions::new().append(true).open(log)
            .map_err(|e|e.to_string())?;
        writeln!(output,"elapsed={:.2}s sent={} positive={} nxdomain={} nodata={} timeout={} invalid_reply={} send_error={} retries={} unresolved={} repair_initial_unresolved={original_unresolved}",
            stats.elapsed,stats.sent,stats.positive,stats.nxdomain,stats.nodata,
            stats.timeout,stats.invalid_reply,stats.send_error,stats.retries,stats.unresolved)
            .map_err(|e|e.to_string())?;
    }
    Ok(stats)
}
#[derive(Clone,Copy)]
enum ProbeExpected {Apex,Negative,Positive(Ipv4Addr)}
fn probe_name(addr:SocketAddr,name:&str,index:usize,timeout:Duration,
    require_aa:bool,expected:ProbeExpected)->bool {
    let bind=if addr.is_ipv4(){"0.0.0.0:0"}else{"[::]:0"};
    let Ok(socket)=UdpSocket::bind(bind) else {return false};
    if socket.connect(addr).is_err() {return false;}
    let _=index;
    for _attempt in 0..2 {
        let id=dns::random_id();
        let mut query=dns::query(name,id);
        if require_aa {query[2]&=!1;}
        if socket.send(&query).is_err() {continue;}
        let started=Instant::now();let mut buffer=[0u8;2048];
        loop {
            let Some(remaining)=timeout.checked_sub(started.elapsed()) else {break};
            if socket.set_read_timeout(Some(remaining)).is_err() {break;}
            let Ok(size)=socket.recv(&mut buffer) else {break};
            let outcome=match dns::parse_reply_checked(&buffer[..size],id,name,require_aa) {
                // An apex with a large answer must not fail every preflight.
                Some(Outcome::Truncated)=>dns::tcp_query(addr,name,require_aa,timeout)
                    .or(Some(Outcome::Truncated)),
                other=>other,
            };
            match (outcome,expected) {
                (Some(Outcome::Positive(_)|Outcome::NoData),ProbeExpected::Apex)=>return true,
                (Some(Outcome::Positive(answers)),ProbeExpected::Positive(address)) if
                    answers.iter().any(|answer|answer==&address.to_string())=>return true,
                (Some(Outcome::NxDomain),ProbeExpected::Negative)=>return true,
                (Some(Outcome::Positive(answers)),ProbeExpected::Negative)=>{
                    eprintln!("wildcard_or_existing_control={} answers={}",name,answers.join(","));
                    return true;
                }
                (Some(Outcome::NoData),ProbeExpected::Negative)=>{
                    eprintln!("wildcard_or_existing_control={} answers=NODATA",name);
                    return true;
                }
                (Some(Outcome::Error(_)|Outcome::Truncated),_)=>break,
                _=>{},
            }
        }
    }
    false
}
pub(crate) fn probe_target(addr:SocketAddr,domain:&str,index:usize,timeout:Duration,
    require_aa:bool,control:Option<&(String,Ipv4Addr)>)->bool {
    // The zone apex must exist. This catches an endpoint that fabricates
    // NXDOMAIN for every name even when no known positive A name was supplied.
    if !probe_name(addr,domain,index,timeout,require_aa,ProbeExpected::Apex) {
        return false;
    }
    let Ok(stamp)=SystemTime::now().duration_since(UNIX_EPOCH) else {return false};
    let negative=format!("q{:x}{index:x}.{domain}",stamp.as_nanos());
    if !dns::valid_labels(&negative) ||
       !probe_name(addr,&negative,index,timeout,require_aa,ProbeExpected::Negative) {return false;}
    control.map_or(true,|(name,address)|
        probe_name(addr,name,index,timeout,require_aa,ProbeExpected::Positive(*address)))
}
fn target_resolvers(c:&Config,control:Option<&(String,Ipv4Addr)>)->Vec<SocketAddr> {
    let addresses=c.resolvers.as_ref().unwrap();
    let next=AtomicUsize::new(0);
    let good=Mutex::new(Vec::<(usize,SocketAddr)>::new());
    // A slower live path must not be declared unavailable merely because the
    // campaign preflight uses a shorter deadline than the scanner itself.
    let timeout=c.timeout;
    thread::scope(|scope| {
        for _ in 0..addresses.len().min(16) {
            let next=&next;let good=&good;
            scope.spawn(move||loop {
                let index=next.fetch_add(1,Ordering::Relaxed);
                let Some(&addr)=addresses.get(index) else {break};
                if probe_target(addr,&c.domain,index,timeout,c.require_aa,control) {
                    good.lock().unwrap().push((index,addr));
                }
            });
        }
    });
    let mut good=good.into_inner().unwrap();
    good.sort_by_key(|(index,_)|*index);
    good.into_iter().map(|(_,addr)|addr).collect()
}
fn consensus_resolvers(all:&[SocketAddr],passes:&[Vec<SocketAddr>;3])->Vec<SocketAddr> {
    all.iter().filter(|addr|passes.iter().filter(|pass|pass.contains(*addr)).count()>=2)
        .copied().collect()
}
fn select_resolvers(base:&[String],path:&Path)->Vec<String> {
    let mut args=base.to_vec();
    for pair in args.chunks_exact_mut(2) {
        if pair[0]=="--resolvers" {pair[1]=path.to_string_lossy().into_owned();}
    }
    args
}

pub fn run(args:&[String])->Result<(),String> {
    let options=option_args(args)?;
    let c=parse(options.base.clone())?;
    if let Some((name,_))=&options.control {
        if !dns::valid_labels(name) || !name.ends_with(&format!(".{}",c.domain)) {
            return Err("--control-name must be a valid subdomain of --domain".into());
        }
    }
    if c.mode!=SourceMode::Exhaustive || c.resolvers.is_none() {
        return Err("campaign mode requires --mode exhaustive and --resolvers".into());
    }
    let generated=make_input(&c)?.len();
    if options.range_start>=generated {
        return Err("--start is outside the generated candidate space".into());
    }
    let remaining=generated-options.range_start;
    let total=options.range_count.unwrap_or(remaining);
    if total>remaining {
        return Err("--count extends beyond the generated candidate space".into());
    }
    let max_rate=options.max_rate.unwrap_or(c.rate);
    if max_rate<c.rate || max_rate>100_000_000 || options.min_rate>c.rate {
        return Err("require 1 <= --min-rate <= --rate <= --max-rate <= 100000000".into());
    }
    let resolver_count=c.resolvers.as_ref().unwrap().len() as u64;
    let resolver_path=c.resolver_file.as_ref().unwrap();
    let resolver_bytes=fs::read(resolver_path).map_err(|e|e.to_string())?;
    let id=fingerprint(&options,&c,total,&resolver_bytes,max_rate);
    fs::create_dir_all(&options.dir).map_err(|e|e.to_string())?;
    let unrelated_entries=fs::read_dir(&options.dir).map_err(|e|e.to_string())?
        .any(|entry|entry.map_or(true,|entry|
            entry.file_name()!="campaign.lock" && entry.file_name()!="auto-resolvers.txt"));
    let _lock=lock_directory(&options.dir)?;
    let state_path=options.dir.join("campaign.state");
    let done_path=options.dir.join("campaign.done");
    let engine_path=options.dir.join("engine.fnv64");
    let executable=running_executable()?;
    let engine_hash=format!("{:016x}\n",file_hash(&executable)?);
    let engine_meta=fs::metadata(&executable).map_err(|e|e.to_string())?;
    let snapshot=options.dir.join("resolvers.snapshot.txt");
    let mut state=if state_path.exists() {
        if fs::read(&snapshot).map_err(|e|e.to_string())?!=resolver_bytes {
            return Err("resolver snapshot differs from the supplied list".into());
        }
        let state=load_state(&state_path,id,total)?;
        if state.range_start!=options.range_start {
            return Err("campaign range start differs from checkpoint".into());
        }
        state
    } else {
        if unrelated_entries {
            return Err("campaign directory is nonempty but has no state file".into());
        }
        fs::write(&snapshot,&resolver_bytes).map_err(|e|e.to_string())?;
        let state=State{range_start:options.range_start,next:0,
            rate:c.rate,unresolved:0,hold:0};
        fs::write(&engine_path,&engine_hash).map_err(|e|e.to_string())?;
        save_state(&state_path,id,total,&state)?;
        state
    };
    if !done_path.exists() {
        let saved=fs::read_to_string(&engine_path).map_err(|_|
            "incomplete legacy campaign has no engine identity; resume with its original binary or start a new campaign directory".to_owned())?;
        if saved!=engine_hash {
            return Err("scanner executable changed during this campaign; resume with its original binary or start a new campaign directory".into());
        }
    }
    if done_path.exists() {
        let actual=fs::read_to_string(&done_path).map_err(|e|e.to_string())?;
        let legacy=format!("{id:016x}\n{total}\n");
        if state.next!=total || (!actual.starts_with(&legacy)) {
            return Err("campaign completion marker does not match the state".into());
        }
        let expected=completion_marker(&options.dir,id,total)?;
        if actual!=legacy && actual!=expected {
            return Err("campaign final reports differ from the completion marker".into());
        }
        if actual==legacy {
            eprintln!("campaign uses a legacy completion marker without report hashes");
        }
        eprintln!("campaign complete: {} candidates, hits at {}",
            total,options.dir.join("hits.tsv").display());
        return Ok(());
    }
    let mut child_args=Vec::new();
    let mut iter=options.base.chunks_exact(2);
    for pair in &mut iter {
        match pair[0].as_str() {
            "--rate"|"--resolver-rate"=>{},
            "--resolvers"=>{
                child_args.push(pair[0].clone());
                child_args.push(snapshot.to_string_lossy().into_owned());
            }
            _=>child_args.extend_from_slice(pair),
        }
    }
    if !iter.remainder().is_empty() {return Err("invalid campaign argument pairing".into());}
    eprintln!("campaign start={} total={} next={} chunk_size={} rate={} max_rate={} resolvers={}",
        options.range_start,total,state.next,options.chunk_size,state.rate,max_rate,resolver_count);
    event(&options.dir,"run",state.next,state.rate,resolver_count)?;
    while state.next<total {
        let current=fs::metadata(&executable).map_err(|e|e.to_string())?;
        if current.len()!=engine_meta.len() ||
            current.modified().ok()!=engine_meta.modified().ok() {
            return Err("scanner executable changed while campaign was running; checkpoint preserved".into());
        }
        let start=options.range_start+state.next;
        let count=options.chunk_size.min(total-state.next);
        let stem=format!("chunk-{start:012}");
        let hits_partial=options.dir.join(format!("{stem}-hits.partial.tsv"));
        let errors_partial=options.dir.join(format!("{stem}-unresolved.partial.tsv"));
        let log_partial=options.dir.join(format!("{stem}.partial.log"));
        let mut recovery_attempt=0u32;
        let (mut stats,rate)=loop {
            event(&options.dir,"preflight_start",start,state.rate,resolver_count)?;
            let mut active=target_resolvers(&c,options.control.as_ref());
            let endpoint_count=c.resolvers.as_ref().unwrap().len();
            if active.len().saturating_mul(2)<=endpoint_count &&
                active.len()<endpoint_count {
                // A transient partial preflight can strand a whole large chunk
                // on a tiny resolver subset. Recheck before fixing its pool.
                let first=active;
                thread::sleep(Duration::from_millis(150));
                let second=target_resolvers(&c,options.control.as_ref());
                thread::sleep(Duration::from_millis(300));
                let third=target_resolvers(&c,options.control.as_ref());
                active=consensus_resolvers(c.resolvers.as_ref().unwrap(),
                    &[first,second,third]);
                eprintln!("campaign target_preflight_consensus={}/{}",active.len(),resolver_count);
            }
            event(&options.dir,"preflight_end",start,state.rate,active.len() as u64)?;
            eprintln!("campaign target_preflight={}/{}",active.len(),resolver_count);
            if active.is_empty() {
                if options.range_count.is_some() && recovery_attempt>=3 {
                    return Err(format!("no resolver answered a fresh name under {}; campaign paused at index {}",
                        c.domain,start));
                }
                recovery_attempt=recovery_attempt.saturating_add(1);
                backoff(&mut state,options.min_rate);
                save_state(&state_path,id,total,&state)?;
                let wait=recovery_delay(recovery_attempt);
                eprintln!("campaign target path unavailable; retry={recovery_attempt} rate={} wait={}s next={start}",
                    state.rate,wait.as_secs());
                event(&options.dir,"backoff",start,state.rate,wait.as_secs())?;
                thread::sleep(wait);
                continue;
            }
            let active_path=options.dir.join("active-resolvers.txt");
            fs::write(&active_path,active.iter().map(|addr|format!("{addr}\n")).collect::<String>())
                .map_err(|e|e.to_string())?;
            let active_args=select_resolvers(&child_args,&active_path);
            let rate=state.rate;
            // Adaptive mode may shift work to healthy addresses while one is
            // cooling or the in-chunk ceiling recovers. The global pacer still
            // caps the combined attempt rate.
            let desired_per_rate=if c.rate_control==RateControlMode::Adaptive {
                max_rate
            } else {rate.div_ceil(active.len() as u64)};
            let per_rate=if options.resolver_rate_explicit {
                desired_per_rate.min(c.resolver_rate)
            } else {desired_per_rate};
            event(&options.dir,"chunk_start",start,rate,count)?;
            let recovery_ceiling=(c.rate_control==RateControlMode::Adaptive)
                .then_some(max_rate);
            match run_chunk(&active_args,start,count,rate,per_rate,recovery_ceiling,
                &hits_partial,&errors_partial,&log_partial) {
                Ok(initial)=>{
                    let stats=if initial.unresolved>0 {
                        repair_chunk(&c,&options,&child_args,&stem,start,count,
                            &hits_partial,&errors_partial,&log_partial,initial)?
                    } else {initial};
                    if stats.unresolved>0 {
                        let stuck=unresolved_entries(&errors_partial)?;
                        let previous=previous_unresolved(&options.dir,&stem)?;
                        if name_specific(&stuck,previous.as_deref(),count,stats.conclusive) {
                            let mut reasons:Vec<&str>=stuck.iter().map(|(_,r)|r.as_str()).collect();
                            reasons.sort_unstable();reasons.dedup();
                            eprintln!("campaign chunk {start}: committing {} name-specific unresolved names (reasons {}); they are kept in {stem}-unresolved.tsv and replayed at the end",
                                stats.unresolved,reasons.join(","));
                            event(&options.dir,"commit_unresolved",start,rate,stats.unresolved)?;
                            break (stats,rate)
                        }
                        recovery_attempt=recovery_attempt.saturating_add(1);
                        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)
                            .map_err(|e|e.to_string())?.as_millis();
                        let prefix=options.dir.join(format!("{stem}-unresolved-{stamp}"));
                        let failed_log=prefix.with_extension("log");
                        fs::rename(&log_partial,&failed_log).map_err(|e|e.to_string())?;
                        fs::rename(&hits_partial,prefix.with_extension("hits.tsv"))
                            .map_err(|e|e.to_string())?;
                        fs::rename(&errors_partial,prefix.with_extension("unresolved.tsv"))
                            .map_err(|e|e.to_string())?;
                        if options.range_count.is_some() {
                            return Err(format!("chunk {start} still has {} unresolved names; checkpoint preserved; see {}",
                                stats.unresolved,failed_log.display()));
                        }
                        backoff(&mut state,options.min_rate);
                        save_state(&state_path,id,total,&state)?;
                        let wait=recovery_delay(recovery_attempt);
                        eprintln!("campaign chunk unresolved; retry={recovery_attempt} remaining={} rate={} wait={}s next={start}",
                            stats.unresolved,state.rate,wait.as_secs());
                        event(&options.dir,"backoff",start,state.rate,wait.as_secs())?;
                        thread::sleep(wait);
                        continue;
                    }
                    event(&options.dir,"chunk_end",start,rate,stats.conclusive)?;
                    break (stats,rate)
                },
                Err(error) if stalled(&log_partial)=>{
                    recovery_attempt=recovery_attempt.saturating_add(1);
                    let failed_log=options.dir.join(format!("{stem}-stalled-{recovery_attempt}.log"));
                    fs::rename(&log_partial,&failed_log).map_err(|e|e.to_string())?;
                    if options.range_count.is_some() && recovery_attempt>3 {
                        return Err(format!("{error}; automatic recovery exhausted; see {}",
                            failed_log.display()));
                    }
                    backoff(&mut state,options.min_rate);
                    save_state(&state_path,id,total,&state)?;
                    let wait=recovery_delay(recovery_attempt);
                    eprintln!("campaign target path stalled; retry={recovery_attempt} rate={} wait={}s next={start} log={}",
                        state.rate,wait.as_secs(),failed_log.display());
                    event(&options.dir,"backoff",start,state.rate,wait.as_secs())?;
                    thread::sleep(wait);
                }
                Err(error)=>return Err(error),
            }
        };
        fs::rename(&hits_partial,options.dir.join(format!("{stem}-hits.tsv")))
            .map_err(|e|e.to_string())?;
        fs::rename(&errors_partial,options.dir.join(format!("{stem}-unresolved.tsv")))
            .map_err(|e|e.to_string())?;
        fs::rename(&log_partial,options.dir.join(format!("{stem}.log")))
            .map_err(|e|e.to_string())?;
        state.next+=count;
        state.unresolved+=stats.unresolved;
        // Name-specific failures say nothing about path capacity.
        stats.unresolved=0;
        let retry_ratio=stats.retries as f64/count as f64;
        let productive_rate=stats.conclusive as f64/stats.elapsed.max(0.001);
        update_rate_after_chunk(&mut state,rate,options.min_rate,max_rate,count,&stats);
        save_state(&state_path,id,total,&state)?;
        event(&options.dir,"commit",state.next,state.rate,state.unresolved)?;
        eprintln!("campaign next={}/{} progress={:.4}% rate_next={} recovery_hold={} resolved_pps={:.0} retry_pct={:.2}% unresolved_total={}",
            state.next,total,100.0*state.next as f64/total as f64,state.rate,state.hold,
            productive_rate,100.0*retry_ratio,state.unresolved);
    }
    merge(&options.dir,total,options.chunk_size,options.range_start)?;
    let mut remaining=state.unresolved;
    let mut input=options.dir.join("unresolved.tsv");
    for round in 1..=2 {
        if remaining==0 {break;}
        let active=target_resolvers(&c,options.control.as_ref());
        if active.is_empty() {
            return Err(format!("no resolver answered a fresh name under {}; {} names await replay",
                c.domain,remaining));
        }
        let active_path=options.dir.join("active-resolvers.txt");
        fs::write(&active_path,active.iter().map(|addr|format!("{addr}\n")).collect::<String>())
            .map_err(|e|e.to_string())?;
        let active_args=select_resolvers(&child_args,&active_path);
        let stem=format!("replay-{round}");
        let hits_partial=options.dir.join(format!("{stem}-hits.partial.tsv"));
        let errors_partial=options.dir.join(format!("{stem}-unresolved.partial.tsv"));
        let log_partial=options.dir.join(format!("{stem}.partial.log"));
        let rate=state.rate.min(500).max(options.min_rate);
        let desired_per_rate=if c.rate_control==RateControlMode::Adaptive {
            rate
        } else {rate.div_ceil(active.len() as u64)};
        let per_rate=if options.resolver_rate_explicit {
            desired_per_rate.min(c.resolver_rate)
        } else {desired_per_rate};
        let args=replay_arguments(&active_args,&input);
        let stats=run_chunk(&args,0,remaining,rate,per_rate,None,
            &hits_partial,&errors_partial,&log_partial)?;
        let hits=options.dir.join(format!("{stem}-hits.tsv"));
        let errors=options.dir.join(format!("{stem}-unresolved.tsv"));
        fs::rename(&hits_partial,&hits).map_err(|e|e.to_string())?;
        fs::rename(&errors_partial,&errors).map_err(|e|e.to_string())?;
        fs::rename(&log_partial,options.dir.join(format!("{stem}.log")))
            .map_err(|e|e.to_string())?;
        let mut merged_hits=OpenOptions::new().append(true)
            .open(options.dir.join("hits.tsv")).map_err(|e|e.to_string())?;
        io::copy(&mut BufReader::new(File::open(&hits).map_err(|e|e.to_string())?),
            &mut merged_hits).map_err(|e|e.to_string())?;
        remaining=stats.unresolved;
        input=errors;
        eprintln!("campaign replay_round={round} remaining={remaining}");
    }
    if state.unresolved!=0 {
        fs::copy(&input,options.dir.join("unresolved.tsv")).map_err(|e|e.to_string())?;
    }
    if remaining!=0 {
        return Err(format!("campaign covered all candidates but {remaining} remain unresolved; see {}",
            options.dir.join("unresolved.tsv").display()));
    }
    let done_temp=options.dir.join("campaign.done.tmp");
    fs::write(&done_temp,completion_marker(&options.dir,id,total)?)
        .map_err(|e|e.to_string())?;
    fs::rename(&done_temp,&done_path).map_err(|e|e.to_string())?;
    eprintln!("campaign complete: {} candidates, hits at {}",
        total,options.dir.join("hits.tsv").display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn name_specific_failures_commit_but_path_outages_do_not() {
        let entry=|name:&str,reason:&str|(name.to_owned(),reason.to_owned());
        let servfail=[entry("5.example.test","RCODE=2")];
        assert!(name_specific(&servfail,None,10,9));
        assert!(!name_specific(&servfail,None,10,0),"nothing resolved: the path may be down");
        let broad:Vec<_>=(0..3).map(|i|entry(&format!("{i}.example.test"),"RCODE=2")).collect();
        assert!(!name_specific(&broad,None,10,7),"30% of a chunk is not name-specific");
        let timeout=[entry("7.example.test","TIMEOUT")];
        assert!(!name_specific(&timeout,None,10,9),"a lone timeout gets another full attempt");
        assert!(name_specific(&timeout,Some(&["7.example.test".to_owned()]),10,9));
        assert!(!name_specific(&timeout,Some(&["8.example.test".to_owned()]),10,9));

        let dir=std::env::temp_dir().join(format!("subdns-stuck-{}-{}",std::process::id(),
            dns::random_u64()));
        fs::create_dir_all(&dir).unwrap();
        let stem="chunk-000000000000";
        assert_eq!(previous_unresolved(&dir,stem).unwrap(),None);
        fs::write(dir.join(format!("{stem}-unresolved-100.unresolved.tsv")),"b.x\tTIMEOUT\n").unwrap();
        fs::write(dir.join(format!("{stem}-unresolved-200.unresolved.tsv")),"z.x\tTIMEOUT\na.x\tTIMEOUT\n").unwrap();
        fs::write(dir.join("chunk-000000000010-unresolved-300.unresolved.tsv"),"q.x\tTIMEOUT\n").unwrap();
        assert_eq!(previous_unresolved(&dir,stem).unwrap(),Some(vec!["a.x".to_owned(),"z.x".to_owned()]));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn partial_preflight_requires_two_consistent_passes() {
        let all:Vec<SocketAddr>=["127.0.0.1:53","127.0.0.2:53","127.0.0.3:53"]
            .into_iter().map(|address|address.parse().unwrap()).collect();
        assert_eq!(consensus_resolvers(&all,&[
            vec![all[0]],all.clone(),all.clone()]),all);
        assert_eq!(consensus_resolvers(&all,&[
            vec![all[0]],vec![all[0],all[1]],vec![all[0],all[2]]]),
            vec![all[0]]);
    }
    #[test]
    fn positive_control_rejects_an_always_nxdomain_server() {
        let socket=UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
        let addr=socket.local_addr().unwrap();
        let server=thread::spawn(move||{
            let mut packet=[0u8;2048];
            for _ in 0..4 {
                let (size,peer)=socket.recv_from(&mut packet).unwrap();
                let mut reply=packet[..size].to_vec();
                reply[2..4].copy_from_slice(&0x8183u16.to_be_bytes());
                reply[8..10].copy_from_slice(&1u16.to_be_bytes());
                let mut data=b"\x02ns\x07example\x04test\x00\x0ahostmaster\x07example\x04test\x00".to_vec();
                data.extend_from_slice(&[0;20]);
                reply.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01\x00\x00\x00\x3c");
                reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
                reply.extend_from_slice(&data);
                socket.send_to(&reply,peer).unwrap();
            }
        });
        assert!(!probe_name(addr,"qaapi.example.test",0,Duration::from_millis(50),
            false,ProbeExpected::Positive(Ipv4Addr::new(10,0,0,8))));
        assert!(!probe_target(addr,"example.test",0,Duration::from_millis(50),false,None));
        server.join().unwrap();
    }
    #[test]
    fn adaptive_rate_uses_completed_answers_and_retries() {
        let healthy=ResultStats{sent:5000,retries:0,timeout:0,unresolved:0,
            conclusive:5000,elapsed:2.65,final_rate:2000,rate_cuts:0,..Default::default()};
        assert_eq!(next_rate(2000,500,3000,5000,&healthy),2500);
        let overloaded=ResultStats{sent:12050,retries:2050,timeout:2050,
            unresolved:0,conclusive:10000,elapsed:4.26,final_rate:5000,rate_cuts:0,..Default::default()};
        assert_eq!(next_rate(5000,500,5000,10000,&overloaded),3500);
        let one_late=ResultStats{sent:5001,retries:1,timeout:1,unresolved:0,
            conclusive:5000,elapsed:3.17,final_rate:5000,rate_cuts:0,..Default::default()};
        assert_eq!(next_rate(5000,500,5000,5000,&one_late),5000);
        let recovered=ResultStats{sent:100942,retries:942,timeout:942,unresolved:0,
            conclusive:100000,elapsed:27.10,final_rate:7000,rate_cuts:1,..Default::default()};
        let mut state=State{range_start:0,next:800000,rate:7000,unresolved:0,hold:0};
        update_rate_after_chunk(&mut state,7000,500,7000,100000,&recovered);
        assert_eq!((state.rate,state.hold),(4900,3),
            "excessive retries still require a cautious next chunk");
        let unresolved=ResultStats{sent:100942,retries:942,timeout:942,unresolved:1,
            conclusive:99999,elapsed:27.10,final_rate:7000,rate_cuts:1,..Default::default()};
        update_rate_after_chunk(&mut state,7000,500,7000,100000,&unresolved);
        assert_eq!((state.rate,state.hold),(4900,3));
        let ramped=ResultStats{sent:200082,retries:82,timeout:82,unresolved:0,
            conclusive:200000,elapsed:36.84,final_rate:6300,rate_cuts:0,..Default::default()};
        update_rate_after_chunk(&mut state,3150,500,6300,200000,&ramped);
        assert_eq!((state.rate,state.hold),(6300,0),
            "a recovered ceiling must persist across the chunk boundary");
        let tail_cut=ResultStats{sent:501153,retries:1153,timeout:1153,unresolved:0,
            conclusive:500000,elapsed:128.06,final_rate:2000,rate_cuts:1,..Default::default()};
        update_rate_after_chunk(&mut state,4000,500,4000,500000,&tail_cut);
        assert_eq!((state.rate,state.hold),(4000,3),
            "a late drain-only cut must not halve the next chunk start");
    }
    #[test]
    fn old_checkpoint_loads_and_recovery_rate_persists() {
        let path=std::env::temp_dir().join(format!("subdns-state-test-{}",std::process::id()));
        fs::write(&path,"subdns-campaign-v1\nid=00000000000000aa\ntotal=100\nnext=40\nrate=2625\nunresolved=0\n").unwrap();
        let mut state=load_state(&path,0xaa,100).unwrap();
        assert_eq!(state.hold,0);
        backoff(&mut state,500);
        assert_eq!((state.next,state.rate,state.hold),(40,1312,8));
        save_state(&path,0xaa,100,&state).unwrap();
        assert_eq!(load_state(&path,0xaa,100).unwrap().hold,8);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn recovered_chunk_with_tail_cut_starts_near_completed_throughput() {
        let result=ResultStats{sent:501677,retries:1677,timeout:1677,
            unresolved:0,conclusive:500000,elapsed:80.85,
            final_rate:3500,rate_cuts:1,..Default::default()};
        let mut state=State{range_start:0,next:500000,rate:3500,unresolved:0,hold:3};
        update_rate_after_chunk(&mut state,3500,3500,7000,500000,&result);
        assert!((5500..=5600).contains(&state.rate),"rate={}",state.rate);
    }
    #[test]
    fn recovered_rate_does_not_override_retry_backoff() {
        let result=ResultStats{sent:503729,retries:3729,timeout:3729,
            unresolved:0,conclusive:500000,elapsed:52.38,
            final_rate:10000,rate_cuts:0,..Default::default()};
        let mut state=State{range_start:0,next:500000,rate:7658,unresolved:0,hold:0};
        update_rate_after_chunk(&mut state,7658,1000,10000,500000,&result);
        assert_eq!((state.rate,state.hold),(7000,3));
        let live=ResultStats{sent:503032,retries:3032,timeout:3032,
            unresolved:0,conclusive:500000,elapsed:59.37,
            final_rate:10000,rate_cuts:1,..Default::default()};
        update_rate_after_chunk(&mut state,9009,1000,10000,500000,&live);
        assert_eq!((state.rate,state.hold),(7000,3),
            "a recovered in-chunk cut must not hide a 0.61% retry rate");
        state.rate=10000;
        update_rate_after_chunk(&mut state,10000,1000,10000,500000,&result);
        assert_eq!((state.rate,state.hold),(7000,3));
    }
    #[test]
    fn nominal_rate_cannot_outrun_long_chunk_completed_capacity() {
        let observed=ResultStats{sent:500989,retries:989,timeout:989,
            conclusive:500000,elapsed:272.72,final_rate:38728,rate_cuts:4,
            ..Default::default()};
        let mut state=State{range_start:0,next:5000000,rate:7990,
            unresolved:0,hold:0};
        update_rate_after_chunk(&mut state,7990,500,50000,500000,&observed);
        assert!((2700..=2800).contains(&state.rate),"rate={}",state.rate);
        assert_eq!(state.hold,3);
    }
    #[test]
    fn long_tail_does_not_erase_mid_chunk_capacity() {
        let observed=ResultStats{sent:500000,conclusive:500000,elapsed:300.0,
            pre_tail_rate:9000.0,final_rate:20000,..Default::default()};
        let mut state=State{range_start:0,next:500000,rate:10000,
            unresolved:0,hold:0};
        update_rate_after_chunk(&mut state,10000,500,30000,500000,&observed);
        assert_eq!((state.rate,state.hold),(13500,3));
    }
}
