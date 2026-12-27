//! Linux `/proc` collectors. Read-only: this module never writes, never runs
//! external commands, and never opens packet sockets.

use crate::model::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Maximum distinct remote endpoints kept per process (bounds output size).
pub const MAX_REMOTES_PER_PROCESS: usize = 32;
/// Maximum listening/bound local endpoints recorded per process.
pub const MAX_LISTENERS_PER_PROCESS: usize = 16;
/// Cap how many PIDs are inspected per sample so a pathological PID table
/// cannot make a sample unbounded.
pub const MAX_PIDS_PER_SAMPLE: usize = 8192;
/// Maximum candidate owners retained for one ambiguous socket.
pub const MAX_OWNER_CANDIDATES: usize = 32;
/// Maximum PIDs listed inline in the ambiguity reason string.
const MAX_REASON_PIDS: usize = 8;
/// Maximum stored executable path characters.
const MAX_EXE_PATH_CHARS: usize = 512;
/// Maximum executable size hashed for a fingerprint (4 MiB).
const MAX_EXE_HASH_BYTES: u64 = 4 * 1024 * 1024;
/// Bound the in-process executable hash cache.
const MAX_HASH_CACHE_ENTRIES: usize = 256;

/// inode, device, mtime, ctime (each with nanoseconds) and length.
type HashKey = (u64, u64, i64, i64, i64, i64, u64);
static HASH_CACHE: OnceLock<Mutex<HashMap<HashKey, String>>> = OnceLock::new();

/// Raw record parsed from `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSocket {
    pub proto: String,
    pub local: String,
    pub remote: Option<String>,
    pub state: String,
    pub inode: u64,
    pub uid: u32,
    /// Network-namespace inode the table was read from (`net:[N]` -> N).
    /// Socket inode numbers are only unique within a namespace.
    pub netns: u64,
}

pub fn effective_uid() -> u32 {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

/// Decode the kernel's little-endian hex IPv4 `AABBCCDD:PORT`.
pub fn decode_v4(addr_hex: &str, port_hex: &str) -> Option<String> {
    if addr_hex.len() != 8 || port_hex.len() != 4 {
        return None;
    }
    let v = u32::from_str_radix(addr_hex, 16).ok()?;
    // /proc prints the address word in host byte order; recover the memory
    // bytes in network order directly.
    let ip = Ipv4Addr::from(v.to_ne_bytes());
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(format!("{ip}:{port}"))
}

/// Decode the kernel's IPv6 representation: four 32-bit words, each written
/// in host byte order (little-endian on the platforms NetLens targets).
pub fn decode_v6(addr_hex: &str, port_hex: &str) -> Option<String> {
    if addr_hex.len() != 32 || port_hex.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for word in 0..4 {
        let chunk = &addr_hex[word * 8..word * 8 + 8];
        let w = u32::from_str_radix(chunk, 16).ok()?;
        bytes[word * 4..word * 4 + 4].copy_from_slice(&w.to_ne_bytes());
    }
    let ip = Ipv6Addr::from(bytes);
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(format!("[{ip}]:{port}"))
}

pub fn state_name(code: &str, is_udp: bool) -> String {
    let base = match code {
        "01" => "established",
        "02" => "syn_sent",
        "03" => "syn_recv",
        "04" => "fin_wait1",
        "05" => "fin_wait2",
        "06" => "time_wait",
        "07" => {
            if is_udp {
                "unconnected"
            } else {
                "close"
            }
        }
        "08" => "close_wait",
        "09" => "last_ack",
        "0A" => "listen",
        "0B" => "closing",
        "0C" => "new_syn_recv",
        _ => "unknown",
    };
    base.to_string()
}

fn is_unspecified(endpoint: &str) -> bool {
    endpoint.starts_with("0.0.0.0:") || endpoint.starts_with("[::]:")
}

/// Parse one `/proc/net/*` table. Malformed lines are skipped, never fatal.
pub fn parse_net_table(content: &str, proto: &str) -> Vec<RawSocket> {
    let is_v6 = proto.ends_with('6');
    let is_udp = proto.starts_with("udp");
    let decode = if is_v6 { decode_v6 } else { decode_v4 };
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some(local), Some(remote)) = (
            f[1].split_once(':').and_then(|(a, p)| decode(a, p)),
            f[2].split_once(':').and_then(|(a, p)| decode(a, p)),
        ) else {
            continue;
        };
        let state = state_name(f[3], is_udp);
        let remote = if is_unspecified(&remote) || state == "listen" {
            None
        } else {
            Some(remote)
        };
        let inode = f[9].parse::<u64>().unwrap_or(0);
        let uid = f[7].parse::<u32>().unwrap_or(0);
        out.push(RawSocket {
            proto: proto.to_string(),
            local,
            remote,
            state,
            inode,
            uid,
            netns: 0,
        });
    }
    out
}

/// Extract the inode number from a `net:[N]` readlink target.
fn netns_inum(link: &Path) -> Option<u64> {
    let s = link.to_string_lossy();
    s.strip_prefix("net:[")?.strip_suffix(']')?.parse().ok()
}

/// Read a kernel or system text file. Process names and paths may hold any
/// bytes, so one that is not UTF-8 must not make the whole file unreadable.
fn read_proc_text(path: impl AsRef<Path>) -> std::io::Result<String> {
    fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// The `/proc` directory to read a process through. A process whose main
/// thread has exited keeps its sockets, but loses its own `fd`, `ns` and `net`
/// entries; they stay readable under one of its other threads.
fn proc_dir(pid: u32) -> PathBuf {
    let own = PathBuf::from(format!("/proc/{pid}"));
    if fs::read_link(own.join("ns/net")).is_ok() {
        return own;
    }
    let exited =
        read_proc_text(own.join("stat")).is_ok_and(|stat| parse_state_stat(&stat) == Some('Z'));
    if !exited {
        return own;
    }
    fs::read_dir(own.join("task"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .find(|thread| fs::read_link(thread.join("ns/net")).is_ok())
        .unwrap_or(own)
}

/// Read one proc-net table through a process in the target namespace:
/// `/proc/<pid>/net/<name>` shows that process's network namespace.
fn read_net_table_via(pid: u32, name: &str) -> std::io::Result<Vec<RawSocket>> {
    read_proc_text(proc_dir(pid).join("net").join(name)).map(|s| parse_net_table(&s, name))
}

const NET_TABLES: [&str; 4] = ["tcp", "tcp6", "udp", "udp6"];

/// True when `pid` still has the recorded start time and sits in netns `ns`.
/// Guards table reads against PID reuse and namespace changes mid-scan.
fn pid_in_netns(pid: u32, start_time_ticks: u64, ns: u64) -> bool {
    identity_unchanged(pid, start_time_ticks)
        && fs::read_link(proc_dir(pid).join("ns/net"))
            .ok()
            .and_then(|p| netns_inum(&p))
            == Some(ns)
}

/// Read socket tables for every network namespace that contains at least one
/// fd-visible process. Each table is read once via a representative PID and
/// tagged with its namespace inode so attribution cannot cross namespaces.
/// Returns the sockets plus the number of namespaces that yielded at least
/// one validated table.
fn read_all_sockets(scan: &FdScan) -> (Vec<RawSocket>, u32) {
    // netns inum -> candidate (pid, start_time_ticks)
    let mut reps: BTreeMap<u64, Vec<(u32, u64)>> = BTreeMap::new();
    for (&pid, &(ns, start)) in &scan.pid_netns {
        reps.entry(ns).or_default().push((pid, start));
    }
    let mut v = Vec::new();
    let mut scanned = 0u32;
    for (&ns, pids) in &reps {
        let mut ns_read = false;
        for t in NET_TABLES {
            for &(pid, start) in pids {
                if !pid_in_netns(pid, start, ns) {
                    continue;
                }
                let Ok(mut sockets) = read_net_table_via(pid, t) else {
                    continue;
                };
                // Revalidate after the read: if the PID was reused or moved
                // namespaces while the table was being read, discard it.
                if !pid_in_netns(pid, start, ns) {
                    continue;
                }
                for s in &mut sockets {
                    s.netns = ns;
                }
                v.extend(sockets);
                ns_read = true;
                break;
            }
        }
        scanned += u32::from(ns_read);
    }
    (v, scanned)
}

/// Parse `/proc/net/dev`.
pub fn parse_net_dev(content: &str) -> Vec<IfaceSample> {
    let mut out = Vec::new();
    for line in content.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 9 {
            continue;
        }
        out.push(IfaceSample {
            name: clean_text(name.trim().to_string()),
            rx_bytes: f[0].parse().unwrap_or(0),
            tx_bytes: f[8].parse().unwrap_or(0),
        });
    }
    out
}

pub fn read_ifaces() -> Vec<IfaceSample> {
    read_proc_text("/proc/net/dev")
        .map(|s| parse_net_dev(&s))
        .unwrap_or_default()
}

/// (pid, name, start_time_ticks) owner tuple recorded per socket key.
type OwnerEntry = (u32, String, u64);
/// (socket inode, netns inum) -> candidate owners.
type OwnerMap = HashMap<(u64, u64), Vec<OwnerEntry>>;

/// Result of walking `/proc/<pid>/fd`.
struct FdScan {
    /// (socket inode, netns inum) -> unique owning (pid, name, start_time_ticks)
    /// tuples. Socket inodes are only unique within a network namespace.
    owners: OwnerMap,
    /// pid -> (network-namespace inode, process start ticks) for fd-visible
    /// pids whose identity was still valid when recorded.
    pid_netns: HashMap<u32, (u64, u64)>,
    pids_scanned: u32,
    pids_fd_visible: u32,
    pids_permission_denied: u32,
    pids_truncated: bool,
}

fn process_name(pid: u32) -> String {
    // comm is chosen by the process: it may hold any bytes, including escapes.
    fs::read(format!("/proc/{pid}/comm"))
        .ok()
        .map(|b| clean_text(String::from_utf8_lossy(&b).trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "?".to_string())
}

/// Parse field 22 (starttime) from `/proc/<pid>/stat`; comm can contain spaces
/// and parentheses, so fields after the final ')' are used.
pub fn parse_start_time_stat(stat: &str) -> Option<u64> {
    let idx = stat.rfind(')')?;
    stat[idx + 1..].split_whitespace().nth(19)?.parse().ok()
}

pub(crate) fn process_start_time(pid: u32) -> u64 {
    read_proc_text(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| parse_start_time_stat(&s))
        .unwrap_or(0)
}

/// Parse field 3 (state) from `/proc/<pid>/stat`.
fn parse_state_stat(stat: &str) -> Option<char> {
    stat[stat.rfind(')')? + 1..].trim_start().chars().next()
}

/// Parse field 4 (ppid) from `/proc/<pid>/stat`.
pub fn parse_ppid_stat(stat: &str) -> Option<u32> {
    let idx = stat.rfind(')')?;
    stat[idx + 1..].split_whitespace().nth(1)?.parse().ok()
}

/// Parse the real UID from `/proc/<pid>/status`.
pub fn parse_uid_status(status: &str) -> Option<u32> {
    status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn read_passwd_users() -> HashMap<u32, String> {
    read_proc_text("/etc/passwd")
        .map(|content| {
            content
                .lines()
                .filter_map(|line| {
                    let mut fields = line.split(':');
                    let name = fields.next()?;
                    let _password = fields.next()?;
                    let uid = fields.next()?.parse::<u32>().ok()?;
                    (!name.is_empty()).then(|| (uid, name.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Fingerprint an executable. Callers pass `/proc/<pid>/exe`, which opens the
/// image the process is running; a path string could name a planted file.
fn executable_hash(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_EXE_HASH_BYTES {
        return None;
    }
    let key = (
        meta.ino(),
        meta.dev(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        meta.len(),
    );
    let cache = HASH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(value) = guard.get(&key)
    {
        return Some(value.clone());
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(MAX_EXE_HASH_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let value = format!("fnv1a64:{hash:016x}");
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_HASH_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, value.clone());
    }
    Some(value)
}

#[derive(Default)]
struct DeepProc {
    ppid: Option<u32>,
    uid: Option<u32>,
    user: Option<String>,
    exe: Option<String>,
    exe_inode: Option<u64>,
    exe_device: Option<u64>,
    exe_hash: Option<String>,
    net_ns: Option<String>,
    container_id: Option<String>,
}

/// Extract a container ID from cgroup membership text (v1 or v2). Recognizes
/// Docker, Podman/libpod, containerd, CRI-O, and generic 64-hex path segments
/// or `<runtime>-<id>.scope` systemd units.
fn container_id_from_cgroup(text: &str) -> Option<String> {
    const ID_LEN: usize = 64;
    for line in text.lines() {
        let mut segment = line.rsplit('/').next().unwrap_or("").trim();
        if let Some(stripped) = segment.strip_suffix(".scope") {
            segment = stripped;
        }
        for prefix in [
            "cri-containerd-",
            "containerd-",
            "cri-o-",
            "libpod-",
            "docker-",
        ] {
            if let Some(rest) = segment.strip_prefix(prefix) {
                segment = rest;
                break;
            }
        }
        if segment.len() == ID_LEN && segment.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(segment.to_string());
        }
    }
    None
}

fn deep_proc(pid: u32, expected_start: u64, users: &HashMap<u32, String>) -> DeepProc {
    let base = proc_dir(pid);
    let stat = read_proc_text(base.join("stat")).ok();
    let ppid = stat.as_deref().and_then(parse_ppid_stat);
    let uid = read_proc_text(base.join("status"))
        .ok()
        .and_then(|s| parse_uid_status(&s))
        .or_else(|| fs::metadata(&base).ok().map(|m| m.uid()));
    let user = uid.and_then(|u| users.get(&u).cloned());
    let exe_path = fs::read_link(base.join("exe")).ok();
    let exe = exe_path
        .as_ref()
        .map(|p| clean_text(truncate_chars(&p.to_string_lossy(), MAX_EXE_PATH_CHARS)));
    // Both follow the kernel's link to the running image, never its path text.
    let running = base.join("exe");
    let meta = fs::metadata(&running).ok();
    let exe_hash = executable_hash(Path::new(&running));
    let (exe_inode, exe_device) = meta.map_or((None, None), |m| (Some(m.ino()), Some(m.dev())));
    let net_ns = fs::read_link(base.join("ns/net"))
        .ok()
        .map(|p| truncate_chars(&p.to_string_lossy(), 64));
    let container_id = read_proc_text(base.join("cgroup"))
        .ok()
        .and_then(|s| container_id_from_cgroup(&s));
    if expected_start != 0 && process_start_time(pid) != expected_start {
        return DeepProc::default();
    }
    DeepProc {
        ppid,
        uid,
        user,
        exe,
        exe_inode,
        exe_device,
        exe_hash,
        net_ns,
        container_id,
    }
}

fn add_owner(owners: &mut OwnerMap, key: (u64, u64), owner: OwnerEntry) {
    let list = owners.entry(key).or_default();
    // A process can hold the same socket inode through duplicated FDs; that is
    // not shared ownership and must not be reported as ambiguous.
    if !list.contains(&owner) {
        list.push(owner);
    }
}

fn pid_identity(pid: u32) -> Option<(String, u64)> {
    let start = process_start_time(pid);
    if start == 0 {
        return None;
    }
    Some((process_name(pid), start))
}

fn identity_unchanged(pid: u32, start_time_ticks: u64) -> bool {
    start_time_ticks != 0 && process_start_time(pid) == start_time_ticks
}

fn scan_fds(euid: u32) -> FdScan {
    scan_fds_capped(euid, MAX_PIDS_PER_SAMPLE)
}

fn scan_fds_capped(euid: u32, max_pids: usize) -> FdScan {
    let mut scan = FdScan {
        owners: HashMap::new(),
        pid_netns: HashMap::new(),
        pids_scanned: 0,
        pids_fd_visible: 0,
        pids_permission_denied: 0,
        pids_truncated: false,
    };
    let Ok(entries) = fs::read_dir("/proc") else {
        return scan;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if scan.pids_scanned as usize >= max_pids {
            scan.pids_truncated = true;
            break;
        }
        scan.pids_scanned += 1;
        // Other users' `/proc/<pid>/fd` directories are normally unreadable;
        // skip them without attempting the read_dir syscall.
        if euid != 0
            && euid != u32::MAX
            && fs::metadata(format!("/proc/{pid}"))
                .map(|m| m.uid() != euid)
                .unwrap_or(true)
        {
            scan.pids_permission_denied += 1;
            continue;
        }
        let dir = proc_dir(pid);
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            scan.pids_permission_denied += 1;
            continue;
        };
        scan.pids_fd_visible += 1;
        // Record identity before reading fds, and verify it again afterwards.
        // If the PID exits and is reused mid-scan, its fds are discarded.
        let Some((pname, start)) = pid_identity(pid) else {
            scan.pids_permission_denied += 1;
            continue;
        };
        // Socket inodes are only unique within a network namespace; record the
        // namespace so fd ownership cannot leak across namespaces.
        let Some(netns) = fs::read_link(dir.join("ns/net"))
            .ok()
            .and_then(|p| netns_inum(&p))
        else {
            continue;
        };
        scan.pid_netns.insert(pid, (netns, start));
        let mut inodes = Vec::new();
        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(s) = link.to_str() else { continue };
            let Some(inode) = s
                .strip_prefix("socket:[")
                .and_then(|r| r.strip_suffix(']'))
                .and_then(|n| n.parse::<u64>().ok())
            else {
                continue;
            };
            inodes.push(inode);
        }
        if !identity_unchanged(pid, start) {
            // The PID was reused mid-scan: drop the namespace record so
            // read_all_sockets cannot read tables through the wrong process.
            scan.pid_netns.remove(&pid);
            continue;
        }
        for inode in inodes {
            add_owner(
                &mut scan.owners,
                (inode, netns),
                (pid, pname.clone(), start),
            );
        }
    }
    scan
}

/// Documented connection-activity score. Never bytes.
pub fn activity_score(established: u32, connecting: u32, other_non_listening: u32) -> u32 {
    established
        .saturating_mul(2)
        .saturating_add(connecting.saturating_mul(3))
        .saturating_add(other_non_listening)
}

fn capped_keys(map: BTreeMap<String, ()>, cap: usize, truncated: &mut bool) -> Vec<String> {
    let mut keys: Vec<String> = map.into_keys().collect();
    if keys.len() > cap {
        *truncated = true;
        keys.truncate(cap);
    }
    keys
}

/// Listener addresses keyed by network namespace, "is UDP", and port.
type ListenerIndex = HashMap<(u64, bool, u16), Vec<IpAddr>>;

fn is_listener_state(state: &str) -> bool {
    matches!(state, "listen" | "unconnected")
}

/// Index key and canonical address of a socket's local end.
fn local_key(s: &RawSocket) -> Option<((u64, bool, u16), IpAddr)> {
    let addr: SocketAddr = s.local.parse().ok()?;
    let udp = s.proto.starts_with("udp");
    Some(((s.netns, udp, addr.port()), addr.ip().to_canonical()))
}

/// Index every listener seen, including ones no process can be named for.
fn listener_index(raw: &[RawSocket]) -> ListenerIndex {
    let mut index = ListenerIndex::new();
    for (key, ip) in raw
        .iter()
        .filter(|s| is_listener_state(&s.state))
        .filter_map(local_key)
    {
        index.entry(key).or_default().push(ip);
    }
    index
}

/// Whether a connected socket sits on a listened-on address and port, so its
/// remote end is a client that connected in, not a destination. `/proc` does
/// not record direction, so this is inferred.
fn is_inbound(listeners: &ListenerIndex, s: &RawSocket) -> bool {
    local_key(s).is_some_and(|(key, ip)| {
        listeners
            .get(&key)
            .is_some_and(|ips| ips.iter().any(|l| l.is_unspecified() || *l == ip))
    })
}

/// The kernel's default range for temporary source ports.
const DEFAULT_EPHEMERAL_PORTS: RangeInclusive<u16> = 32768..=60999;

fn parse_port_range(text: &str) -> Option<RangeInclusive<u16>> {
    let mut parts = text.split_whitespace().map(str::parse::<u16>);
    Some(parts.next()?.ok()?..=parts.next()?.ok()?)
}

/// The range in `ip_local_port_range`, or the default, with the reason logged.
fn port_range_or_default(read: std::io::Result<String>) -> RangeInclusive<u16> {
    read.map_err(|e| e.to_string())
        .and_then(|s| parse_port_range(&s).ok_or_else(|| format!("unrecognised value {s:?}")))
        .unwrap_or_else(|error| {
            crate::log_event!(
                crate::logging::Level::Warn,
                "collect",
                "temporary port range unavailable, using the default",
                "error" => error
            );
            DEFAULT_EPHEMERAL_PORTS
        })
}

/// Identifies one connection across samples and collector restarts.
type ConnectionKey = (u64, String, String);

/// What classifying one sample needs from the host and from earlier samples.
/// A long-running collector keeps one; a one-shot query starts empty.
pub struct Sampler {
    ephemeral: RangeInclusive<u16>,
    /// Accepted connections in the last sample (inode, local, remote), so
    /// they stay inbound after their listener closes.
    accepted: HashSet<ConnectionKey>,
}

impl Default for Sampler {
    fn default() -> Self {
        Self {
            ephemeral: DEFAULT_EPHEMERAL_PORTS,
            accepted: HashSet::new(),
        }
    }
}

impl Sampler {
    /// Sampler using this host's temporary port range.
    pub fn new() -> Self {
        let range = read_proc_text("/proc/sys/net/ipv4/ip_local_port_range");
        Self {
            ephemeral: port_range_or_default(range),
            ..Self::default()
        }
    }

    /// Sampler that already knows the accepted connections of an earlier
    /// snapshot, so a restarted collector does not forget them.
    pub fn resume(previous: Option<&Snapshot>) -> Self {
        let mut sampler = Self::new();
        sampler.accepted = previous
            .into_iter()
            .flat_map(|s| &s.connections)
            .filter(|c| c.accepted)
            .filter_map(|c| Some((c.inode, c.local.clone(), c.remote.clone()?)))
            .collect();
        sampler
    }

    /// Collect one point-in-time snapshot. Pure read of `/proc`.
    pub fn sample(&mut self, ts_ms: i64) -> Snapshot {
        let euid = effective_uid();
        let scan = scan_fds(euid);
        // Socket tables are read per network namespace discovered during the
        // fd scan, so containers and other namespaces are covered, not just
        // the collector's own namespace.
        let (raw, netns_scanned) = read_all_sockets(&scan);
        build_snapshot(ts_ms, raw, scan, euid, read_ifaces(), netns_scanned, self)
    }

    /// An unconnected UDP socket on a temporary port is how a client that
    /// never calls `connect` looks; it is not a service.
    fn is_transient_udp(&self, s: &RawSocket) -> bool {
        s.state == "unconnected"
            && s.proto.starts_with("udp")
            && local_key(s).is_some_and(|((_, _, port), _)| self.ephemeral.contains(&port))
    }
}

/// Collect one snapshot with no memory of earlier ones.
pub fn collect_snapshot(ts_ms: i64) -> Snapshot {
    Sampler::new().sample(ts_ms)
}

fn build_snapshot(
    ts_ms: i64,
    raw: Vec<RawSocket>,
    mut scan: FdScan,
    euid: u32,
    ifaces: Vec<IfaceSample>,
    netns_scanned: u32,
    sampler: &mut Sampler,
) -> Snapshot {
    // Stable owner order makes ambiguous attribution deterministic.
    for owners in scan.owners.values_mut() {
        owners.sort();
    }

    let mut connections = Vec::with_capacity(raw.len());
    let mut cov = Coverage {
        pids_scanned: scan.pids_scanned,
        pids_fd_visible: scan.pids_fd_visible,
        pids_permission_denied: scan.pids_permission_denied,
        netns_scanned,
        pids_truncated: scan.pids_truncated,
        ..Default::default()
    };

    // pid -> aggregate
    struct Agg {
        start_time_ticks: u64,
        name: String,
        sockets: u32,
        established: u32,
        connecting: u32,
        listening: u32,
        transient_udp: u32,
        other: u32,
        remotes: BTreeMap<String, ()>,
        connecting_remotes: BTreeMap<String, ()>,
        listeners: BTreeMap<String, ()>,
        transient_udp_endpoints: BTreeMap<String, ()>,
    }
    let mut aggs: BTreeMap<(u32, u64), Agg> = BTreeMap::new();
    let listeners = listener_index(&raw);
    let mut accepted = HashSet::new();

    for s in &raw {
        let (
            attribution,
            pid,
            pname,
            start_time_ticks,
            reason,
            owner_candidates,
            owner_candidates_truncated,
        ) = if s.inode == 0 {
            (
                Attribution::Unattributed,
                None,
                None,
                0,
                Some("kernel_owned_or_unnamed_inode".to_string()),
                Vec::new(),
                false,
            )
        } else {
            match scan.owners.get(&(s.inode, s.netns)) {
                Some(v) if v.len() == 1 => (
                    Attribution::Attributed,
                    Some(v[0].0),
                    Some(v[0].1.clone()),
                    v[0].2,
                    None,
                    Vec::new(),
                    false,
                ),
                Some(v) if v.len() > 1 => {
                    let (candidates, candidates_truncated) = owner_candidates(v);
                    let ids: Vec<String> = v
                        .iter()
                        .take(MAX_REASON_PIDS)
                        .map(|(pid, _, _)| pid.to_string())
                        .collect();
                    let mut reason = format!("shared_fd_between_pids:{}", ids.join(","));
                    if v.len() > MAX_REASON_PIDS {
                        reason.push_str(&format!(",+{}_more", v.len() - MAX_REASON_PIDS));
                    }
                    (
                        Attribution::Ambiguous,
                        None,
                        None,
                        0,
                        Some(reason),
                        candidates,
                        candidates_truncated,
                    )
                }
                _ => {
                    let reason = if s.uid != euid {
                        format!("owned_by_other_uid:{}", s.uid)
                    } else if scan.pids_permission_denied > 0 {
                        "owner_fd_not_visible_some_pids_unreadable".to_string()
                    } else {
                        "owner_fd_not_found".to_string()
                    };
                    (
                        Attribution::Unattributed,
                        None,
                        None,
                        0,
                        Some(reason),
                        Vec::new(),
                        false,
                    )
                }
            }
        };
        match attribution {
            Attribution::Attributed => cov.sockets_attributed += 1,
            Attribution::Ambiguous => cov.sockets_ambiguous += 1,
            Attribution::Unattributed => cov.sockets_unattributed += 1,
        }
        cov.sockets_total += 1;

        let key = s
            .remote
            .as_ref()
            .map(|remote| (s.inode, s.local.clone(), remote.clone()));
        let inbound = key
            .as_ref()
            .is_some_and(|k| is_inbound(&listeners, s) || sampler.accepted.contains(k));
        if let Some(k) = key.filter(|_| inbound && s.inode != 0) {
            accepted.insert(k);
        }

        if let (Some(pid), Some(pname)) = (pid, pname.clone()) {
            let agg = aggs.entry((pid, start_time_ticks)).or_insert_with(|| Agg {
                start_time_ticks,
                name: pname.clone(),
                sockets: 0,
                established: 0,
                connecting: 0,
                listening: 0,
                transient_udp: 0,
                other: 0,
                remotes: BTreeMap::new(),
                connecting_remotes: BTreeMap::new(),
                listeners: BTreeMap::new(),
                transient_udp_endpoints: BTreeMap::new(),
            });
            agg.sockets += 1;
            let is_connecting =
                matches!(s.state.as_str(), "syn_sent" | "syn_recv" | "new_syn_recv");
            match s.state.as_str() {
                "established" => agg.established += 1,
                _ if is_connecting => agg.connecting += 1,
                state if is_listener_state(state) => {
                    agg.listening += 1;
                    if sampler.is_transient_udp(s) {
                        agg.transient_udp += 1;
                        agg.transient_udp_endpoints.insert(s.local.clone(), ());
                    } else {
                        agg.listeners.insert(s.local.clone(), ());
                    }
                }
                _ => agg.other += 1,
            }
            // A client's temporary port is new on every reconnect, so peers of
            // accepted connections would read as ever-new destinations.
            if let Some(r) = &s.remote
                && !inbound
            {
                agg.remotes.insert(r.clone(), ());
                if is_connecting {
                    agg.connecting_remotes.insert(r.clone(), ());
                }
            }
        }

        connections.push(Connection {
            protocol: s.proto.clone(),
            local: s.local.clone(),
            remote: s.remote.clone(),
            state: s.state.clone(),
            inode: s.inode,
            pid,
            start_time_ticks: pid.map(|_| start_time_ticks),
            process: pname,
            attribution,
            attribution_reason: reason,
            owner_candidates,
            owner_candidates_truncated,
            accepted: inbound,
        });
    }

    sampler.accepted = accepted;
    let users = read_passwd_users();
    let mut processes = Vec::with_capacity(aggs.len());
    for ((pid, _start), a) in aggs {
        let mut remotes_truncated = false;
        let remotes = capped_keys(a.remotes, MAX_REMOTES_PER_PROCESS, &mut remotes_truncated);
        let mut connecting_remotes_truncated = false;
        let connecting_remotes = capped_keys(
            a.connecting_remotes,
            MAX_REMOTES_PER_PROCESS,
            &mut connecting_remotes_truncated,
        );
        let mut listeners_truncated = false;
        let listeners = capped_keys(
            a.listeners,
            MAX_LISTENERS_PER_PROCESS,
            &mut listeners_truncated,
        );
        let deep = deep_proc(pid, a.start_time_ticks, &users);
        processes.push(ProcInfo {
            pid,
            start_time_ticks: a.start_time_ticks,
            name: a.name,
            sockets: a.sockets,
            established: a.established,
            connecting: a.connecting,
            listening: a.listening,
            transient_udp: a.transient_udp,
            // `anomalies` lowers its confidence when this cap was reached.
            transient_udp_endpoints: a
                .transient_udp_endpoints
                .into_keys()
                .take(MAX_LISTENERS_PER_PROCESS)
                .collect(),
            activity: activity_score(a.established, a.connecting, a.other),
            remotes,
            connecting_remotes,
            listeners,
            remotes_truncated,
            connecting_remotes_truncated,
            listeners_truncated,
            ppid: deep.ppid,
            uid: deep.uid,
            user: deep.user,
            exe: deep.exe,
            exe_inode: deep.exe_inode,
            exe_device: deep.exe_device,
            exe_hash: deep.exe_hash,
            net_ns: deep.net_ns,
            container_id: deep.container_id,
        });
    }
    processes.sort_by(|x, y| {
        y.activity
            .cmp(&x.activity)
            .then(y.sockets.cmp(&x.sockets))
            .then(x.pid.cmp(&y.pid))
    });

    cov.note = if cov.pids_permission_denied > 0 {
        "Some processes could not be inspected. Their sockets appear as unattributed, and \
         sockets in a network namespace with no inspectable process are not listed at all."
            .into()
    } else {
        "All readable processes were inspected; unattributed sockets are typically kernel or "
            .to_string()
            + "closed-owner sockets."
    };
    if cov.pids_truncated {
        cov.note.push_str(&format!(
            " Only the first {MAX_PIDS_PER_SAMPLE} processes were inspected."
        ));
    }

    Snapshot {
        ts_ms,
        ifaces,
        connections,
        processes,
        coverage: cov,
    }
}

/// Read NetLens' own RSS and CPU ticks from `/proc/self`.
pub fn self_usage() -> SelfUsage {
    let rss_kib = read_proc_text("/proc/self/statm")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
        })
        .map(|pages| pages * 4);
    let (u, s) = read_proc_text("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            // comm may contain spaces/parens; fields after the last ')' are stable.
            let idx = stat.rfind(')')?;
            let rest: Vec<&str> = stat[idx + 1..].split_whitespace().collect();
            // rest[0] is state (field 3); utime is field 14 -> rest[11], stime -> rest[12]
            Some((
                rest.get(11)?.parse::<u64>().ok()?,
                rest.get(12)?.parse::<u64>().ok()?,
            ))
        })
        .unzip();
    SelfUsage {
        rss_kib,
        cpu_ticks_user: u,
        cpu_ticks_system: s,
        note: "Self-reported from /proc/self; ticks are USER_HZ units (typically 100 Hz).",
    }
}

/// Build a bounded candidate list. Returns the candidates and whether the
/// owner list was truncated.
fn owner_candidates(owners: &[(u32, String, u64)]) -> (Vec<OwnerIdentity>, bool) {
    let truncated = owners.len() > MAX_OWNER_CANDIDATES;
    let list = owners
        .iter()
        .take(MAX_OWNER_CANDIDATES)
        .map(|(pid, name, start)| OwnerIdentity {
            pid: *pid,
            start_time_ticks: *start,
            process: name.clone(),
        })
        .collect();
    (list, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_v4_loopback_hex() {
        assert_eq!(
            decode_v4("0100007F", "1F90").as_deref(),
            Some("127.0.0.1:8080")
        );
        assert_eq!(decode_v4("00000000", "0000").as_deref(), Some("0.0.0.0:0"));
    }

    #[test]
    fn decodes_v6_loopback_hex() {
        assert_eq!(
            decode_v6("00000000000000000000000001000000", "0050").as_deref(),
            Some("[::1]:80")
        );
    }

    #[test]
    fn parses_net_table_rows() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
 0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0 0\n\
 1: 0100007F:1F90 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 4243 1 0 0\n\
 garbage line\n";
        let rows = parse_net_table(table, "tcp");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].state, "listen");
        assert_eq!(rows[0].remote, None);
        assert_eq!(rows[0].inode, 4242);
        assert_eq!(rows[1].state, "established");
        assert_eq!(rows[1].remote.as_deref(), Some("127.0.0.1:80"));
    }

    #[test]
    fn parses_net_dev() {
        let dev = "Inter-|   Receive                                                |  Transmit\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
    lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n\
  eth0: 500 5 0 0 0 0 0 0 700 7 0 0 0 0 0 0\n";
        let v = parse_net_dev(dev);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].name, "eth0");
        assert_eq!(v[1].rx_bytes, 500);
        assert_eq!(v[1].tx_bytes, 700);
    }

    #[test]
    fn parses_ppid_uid_and_bounds_executable_paths() {
        let stat = "123 (odd ) name) S 7 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 424242 0 0";
        assert_eq!(parse_ppid_stat(stat), Some(7));
        assert_eq!(parse_ppid_stat("malformed"), None);
        let status = "Name:\tpython\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n";
        assert_eq!(parse_uid_status(status), Some(1000));
        assert_eq!(parse_uid_status("Name:\tpython\n"), None);
        let long = "x".repeat(MAX_EXE_PATH_CHARS + 20);
        assert_eq!(
            truncate_chars(&long, MAX_EXE_PATH_CHARS).chars().count(),
            MAX_EXE_PATH_CHARS
        );
    }

    #[test]
    fn container_id_parses_cgroup_runtime_formats() {
        let id = "a".repeat(64);
        let id2 = "0123456789abcdef".repeat(4);
        assert_eq!(
            container_id_from_cgroup(&format!("0::/docker/{id}\n")),
            Some(id.clone())
        );
        assert_eq!(
            container_id_from_cgroup(&format!(
                "0::/user.slice/user-1000.slice/user@1000.service/docker-{id}.scope\n"
            )),
            Some(id.clone())
        );
        assert_eq!(
            container_id_from_cgroup(&format!("0::/machine.slice/libpod-{id}.scope\n")),
            Some(id.clone())
        );
        assert_eq!(
            container_id_from_cgroup(&format!("0::/kubepods.slice/cri-containerd-{id}.scope\n")),
            Some(id.clone())
        );
        assert_eq!(
            container_id_from_cgroup(&format!("1:name=systemd:/docker/{id}\n")),
            Some(id)
        );
        assert_eq!(
            container_id_from_cgroup("0::/user.slice/session.scope\n"),
            None
        );
        assert_eq!(container_id_from_cgroup(""), None);
        assert_eq!(
            container_id_from_cgroup(&format!("0::/docker/{}\n", "a".repeat(63))),
            None
        );
        assert_eq!(
            container_id_from_cgroup(&format!("0::/docker/{id2}extra\n")),
            None
        );
    }

    #[test]
    fn deep_proc_reads_own_optional_attribution() {
        let pid = std::process::id();
        let start = process_start_time(pid);
        let users = read_passwd_users();
        let deep = deep_proc(pid, start, &users);
        assert!(deep.ppid.is_some());
        assert!(deep.uid.is_some());
        assert!(deep.exe.is_some());
        assert!(deep.net_ns.is_some());
        assert!(deep.exe_inode.is_some());
    }

    #[test]
    fn activity_score_is_weighted_not_bytes() {
        assert_eq!(activity_score(1, 1, 0), 5);
        assert_eq!(activity_score(0, 0, 0), 0);
    }

    #[test]
    fn parses_starttime_field_after_comm() {
        let tail: Vec<String> = (3..=22)
            .map(|n| {
                if n == 22 {
                    "424242".into()
                } else {
                    n.to_string()
                }
            })
            .collect();
        let stat = format!("123 (odd ) name) {}", tail.join(" "));
        assert_eq!(parse_start_time_stat(&stat), Some(424242));
        assert_eq!(parse_start_time_stat("malformed"), None);
        assert!(process_start_time(std::process::id()) > 0);
    }

    #[test]
    fn ambiguous_candidates_include_every_owner_and_identity() {
        let owners = vec![
            (10, "a".to_string(), 100),
            (11, "b".to_string(), 200),
            (12, "c".to_string(), 300),
        ];
        let (c, truncated) = owner_candidates(&owners);
        assert_eq!(c.len(), 3);
        assert!(!truncated);
        assert_eq!(
            c[2],
            OwnerIdentity {
                pid: 12,
                start_time_ticks: 300,
                process: "c".into()
            }
        );
    }

    #[test]
    fn owner_candidates_are_capped_and_flag_truncation() {
        let owners: Vec<_> = (0..MAX_OWNER_CANDIDATES + 5)
            .map(|i| (i as u32 + 1, format!("p{i}"), i as u64 + 10))
            .collect();
        let (c, truncated) = owner_candidates(&owners);
        assert_eq!(c.len(), MAX_OWNER_CANDIDATES);
        assert!(truncated);
        assert_eq!(c[MAX_OWNER_CANDIDATES - 1].pid, MAX_OWNER_CANDIDATES as u32);
    }

    #[test]
    fn process_identity_must_match_before_and_after_scan() {
        let pid = std::process::id();
        let start = process_start_time(pid);
        assert!(identity_unchanged(pid, start));
        assert!(!identity_unchanged(pid, start + 1));
        assert!(!identity_unchanged(pid, 0));
        assert!(!identity_unchanged(u32::MAX, 1));
    }

    #[test]
    fn duplicate_fd_owner_is_not_ambiguous() {
        let mut owners = HashMap::new();
        let owner = (42u32, "curl".to_string(), 99u64);
        add_owner(&mut owners, (777, 1), owner.clone());
        add_owner(&mut owners, (777, 1), owner);
        assert_eq!(owners.get(&(777, 1)).map(Vec::len), Some(1));
    }

    #[test]
    fn socket_inodes_do_not_leak_across_network_namespaces() {
        // The same inode number in two namespaces must not share ownership.
        let raw = vec![
            RawSocket {
                proto: "tcp".into(),
                local: "10.0.0.2:5000".into(),
                remote: Some("198.51.100.1:443".into()),
                state: "established".into(),
                inode: 777,
                uid: 1000,
                netns: 4026531993,
            },
            RawSocket {
                proto: "tcp".into(),
                local: "172.17.0.2:5000".into(),
                remote: Some("198.51.100.2:443".into()),
                state: "established".into(),
                inode: 777,
                uid: 1000,
                netns: 4026532000,
            },
        ];
        let mut owners = HashMap::new();
        owners.insert((777, 4026531993), vec![(10u32, "a".to_string(), 1u64)]);
        let scan = FdScan {
            owners,
            pid_netns: HashMap::new(),
            pids_scanned: 1,
            pids_fd_visible: 1,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let snap = build_snapshot(123, raw, scan, 1000, vec![], 2, &mut Sampler::default());
        assert_eq!(snap.coverage.netns_scanned, 2);
        assert_eq!(snap.connections[0].attribution, Attribution::Attributed);
        assert_eq!(snap.connections[0].pid, Some(10));
        assert_eq!(snap.connections[1].attribution, Attribution::Unattributed);
        assert_eq!(snap.connections[1].pid, None);
    }

    #[test]
    fn caps_both_remote_lists_and_marks_truncation() {
        let fill = |count: usize| {
            (0..count)
                .map(|i| (format!("198.51.100.{}:{}", (i % 200) + 1, 1000 + i), ()))
                .collect::<BTreeMap<_, _>>()
        };
        let mut truncated = false;
        let remotes = capped_keys(
            fill(MAX_REMOTES_PER_PROCESS + 1),
            MAX_REMOTES_PER_PROCESS,
            &mut truncated,
        );
        assert_eq!(remotes.len(), MAX_REMOTES_PER_PROCESS);
        assert!(truncated);

        let mut connecting_truncated = false;
        let connecting = capped_keys(
            fill(MAX_REMOTES_PER_PROCESS + 1),
            MAX_REMOTES_PER_PROCESS,
            &mut connecting_truncated,
        );
        assert_eq!(connecting.len(), MAX_REMOTES_PER_PROCESS);
        assert!(connecting_truncated);

        let mut listeners_truncated = false;
        let listeners = capped_keys(
            fill(MAX_LISTENERS_PER_PROCESS + 1),
            MAX_LISTENERS_PER_PROCESS,
            &mut listeners_truncated,
        );
        assert_eq!(listeners.len(), MAX_LISTENERS_PER_PROCESS);
        assert!(listeners_truncated);
    }

    #[test]
    fn ambiguous_sockets_do_not_enter_process_statistics() {
        let raw = vec![
            RawSocket {
                proto: "tcp".into(),
                local: "127.0.0.1:1".into(),
                remote: Some("198.51.100.1:443".into()),
                state: "established".into(),
                inode: 100,
                uid: 1000,
                netns: 4026531840,
            },
            RawSocket {
                proto: "tcp".into(),
                local: "127.0.0.1:2".into(),
                remote: Some("198.51.100.2:443".into()),
                state: "established".into(),
                inode: 200,
                uid: 1000,
                netns: 4026531840,
            },
        ];
        let mut owners = HashMap::new();
        owners.insert(
            (100, 4026531840),
            vec![
                (10u32, "a".to_string(), 1u64),
                (11u32, "b".to_string(), 2u64),
            ],
        );
        owners.insert((200, 4026531840), vec![(10u32, "a".to_string(), 1u64)]);
        let scan = FdScan {
            owners,
            pid_netns: HashMap::new(),
            pids_scanned: 2,
            pids_fd_visible: 2,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let snap = build_snapshot(123, raw, scan, 1000, vec![], 1, &mut Sampler::default());
        let shared = &snap.connections[0];
        assert_eq!(shared.attribution, Attribution::Ambiguous);
        assert_eq!(shared.pid, None);
        assert_eq!(shared.process, None);
        assert_eq!(shared.start_time_ticks, None);
        assert_eq!(shared.owner_candidates.len(), 2);
        assert!(!shared.owner_candidates_truncated);
        let unique = &snap.connections[1];
        assert_eq!(unique.attribution, Attribution::Attributed);
        assert_eq!(unique.pid, Some(10));
        assert_eq!(snap.coverage.sockets_ambiguous, 1);
        assert_eq!(snap.coverage.sockets_attributed, 1);
        // Process 10 owns only the exclusive socket; the shared socket adds nothing.
        assert_eq!(snap.processes.len(), 1);
        assert_eq!(snap.processes[0].pid, 10);
        assert_eq!(snap.processes[0].sockets, 1);
        assert_eq!(snap.processes[0].established, 1);
        assert_eq!(snap.processes[0].activity, 2);
    }

    #[test]
    fn live_snapshot_has_no_payload_fields() {
        let s = collect_snapshot(0);
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("payload"));
        assert!(!json.contains("payload_bytes"));
    }

    #[test]
    fn table_reads_reject_stale_identity_or_namespace() {
        let pid = std::process::id();
        let start = process_start_time(pid);
        let ns = netns_inum(&fs::read_link("/proc/self/ns/net").unwrap()).unwrap();
        assert!(pid_in_netns(pid, start, ns));
        assert!(!pid_in_netns(pid, start + 1, ns));
        assert!(!pid_in_netns(pid, start, ns + 1));

        let scan = |recorded_start| FdScan {
            owners: HashMap::new(),
            pid_netns: HashMap::from([(pid, (ns, recorded_start))]),
            pids_scanned: 1,
            pids_fd_visible: 1,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let (sockets, scanned) = read_all_sockets(&scan(start + 1));
        assert!(sockets.is_empty());
        assert_eq!(scanned, 0);
        assert_eq!(read_all_sockets(&scan(start)).1, 1);
    }

    #[test]
    fn listener_cap_does_not_mark_destination_lists_truncated() {
        let raw: Vec<RawSocket> = (0..=MAX_LISTENERS_PER_PROCESS)
            .map(|i| RawSocket {
                proto: "tcp".into(),
                local: format!("127.0.0.1:{}", 2000 + i),
                remote: None,
                state: "listen".into(),
                inode: 100 + i as u64,
                uid: 1000,
                netns: 4026531840,
            })
            .collect();
        let owners = raw
            .iter()
            .map(|s| ((s.inode, s.netns), vec![(10u32, "a".to_string(), 1u64)]))
            .collect();
        let scan = FdScan {
            owners,
            pid_netns: HashMap::new(),
            pids_scanned: 1,
            pids_fd_visible: 1,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        let snap = build_snapshot(123, raw, scan, 1000, vec![], 1, &mut Sampler::default());
        assert!(snap.processes[0].listeners_truncated);
        assert!(!snap.processes[0].remotes_truncated);
        assert!(!snap.processes[0].connecting_remotes_truncated);
    }

    /// Run a copy of /bin/sh under `name`; it blocks on stdin until killed.
    fn shell_named(tag: &str, name: &str) -> (std::process::Child, std::path::PathBuf) {
        use std::process::{Command, Stdio};
        let dir = std::env::temp_dir().join(format!("netlens-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join(name);
        fs::copy("/bin/sh", &exe).unwrap();
        for _ in 0..50 {
            match Command::new(&exe)
                .args(["-c", "echo ready; read x"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            {
                // spawn() can return before the kernel has renamed the task,
                // so wait until the new program is actually running.
                Ok(mut child) => {
                    let mut ready = [0u8; 6];
                    child
                        .stdout
                        .as_mut()
                        .unwrap()
                        .read_exact(&mut ready)
                        .unwrap();
                    return (child, exe);
                }
                // Another test thread may briefly hold the copy open.
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
        panic!("could not start {}", exe.display());
    }

    fn stop(mut child: std::process::Child, exe: &Path) {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(exe.parent().unwrap());
    }

    #[test]
    fn process_names_keep_parentheses_and_lose_control_characters() {
        let (child, exe) = shell_named("paren", "(sd-pam)");
        assert_eq!(process_name(child.id()), "(sd-pam)");
        stop(child, &exe);
        let (child, exe) = shell_named("escape", "a\x1b[2J\nb");
        assert_eq!(process_name(child.id()), "a?[2J?b");
        stop(child, &exe);
    }

    #[test]
    fn executable_hash_follows_the_running_image_not_its_path() {
        let (child, exe) = shell_named("exehash", "sh");
        let running = format!("/proc/{}/exe", child.id());
        let expected = executable_hash(Path::new("/bin/sh")).expect("small shell");
        fs::remove_file(&exe).unwrap();
        fs::write(exe.with_file_name("sh (deleted)"), b"decoy").unwrap();
        assert!(
            fs::read_link(&running)
                .unwrap()
                .to_string_lossy()
                .ends_with("sh (deleted)")
        );
        let deep = deep_proc(child.id(), 0, &HashMap::new());
        assert_eq!(deep.exe_hash, Some(expected));
        stop(child, &exe);
    }

    #[test]
    fn process_limit_is_reported() {
        let scan = scan_fds_capped(effective_uid(), 1);
        assert!(scan.pids_truncated);
        let snap = build_snapshot(
            1,
            vec![],
            scan,
            effective_uid(),
            vec![],
            0,
            &mut Sampler::default(),
        );
        assert!(snap.coverage.pids_truncated);
        assert!(snap.coverage.note.contains("Only the first"));
        assert!(Frame::from(&snap).pids_truncated);
    }

    // PIDs above the kernel's maximum, so no real /proc entry is read.
    const SERVER: u32 = 900_000_001;
    const CLIENT: u32 = 900_000_002;

    fn sock(proto: &str, local: &str, remote: Option<&str>, inode: u64, netns: u64) -> RawSocket {
        let state = match remote {
            Some(_) => "established",
            None if proto.starts_with("udp") => "unconnected",
            None => "listen",
        };
        RawSocket {
            proto: proto.into(),
            local: local.into(),
            remote: remote.map(Into::into),
            state: state.into(),
            inode,
            uid: 1000,
            netns,
        }
    }

    /// Snapshot where each socket inode is owned by the listed PIDs.
    fn snapshot_of(ts_ms: i64, raw: Vec<RawSocket>, owned: &[(u64, &[u32])]) -> Snapshot {
        snapshot_with(&mut Sampler::default(), ts_ms, raw, owned)
    }

    fn snapshot_with(
        sampler: &mut Sampler,
        ts_ms: i64,
        raw: Vec<RawSocket>,
        owned: &[(u64, &[u32])],
    ) -> Snapshot {
        let mut owners = HashMap::new();
        for s in &raw {
            for (_, pids) in owned.iter().filter(|(inode, _)| *inode == s.inode) {
                for &pid in *pids {
                    let owner = (pid, format!("p{pid}"), u64::from(pid));
                    add_owner(&mut owners, (s.inode, s.netns), owner);
                }
            }
        }
        let scan = FdScan {
            owners,
            pid_netns: HashMap::new(),
            pids_scanned: 1,
            pids_fd_visible: 1,
            pids_permission_denied: 0,
            pids_truncated: false,
        };
        build_snapshot(ts_ms, raw, scan, 1000, vec![], 1, sampler)
    }

    fn remotes_of(snap: &Snapshot, pid: u32) -> Vec<String> {
        let p = snap.processes.iter().find(|p| p.pid == pid).unwrap();
        p.remotes.clone()
    }

    #[test]
    fn accepted_connections_are_not_recorded_as_destinations() {
        let raw = vec![
            // Listed before the listener: table order must not matter.
            sock("tcp", "10.0.0.1:8080", Some("10.0.0.2:51000"), 2, 1),
            sock("tcp", "0.0.0.0:8080", None, 1, 1),
            sock("tcp", "10.0.0.2:51000", Some("10.0.0.1:8080"), 3, 1),
        ];
        let snap = snapshot_of(1, raw, &[(1, &[SERVER]), (2, &[SERVER]), (3, &[CLIENT])]);
        assert!(remotes_of(&snap, SERVER).is_empty());
        assert_eq!(remotes_of(&snap, CLIENT), ["10.0.0.1:8080"]);
        // The live connection table still shows who is connected.
        assert_eq!(
            snap.connections[0].remote.as_deref(),
            Some("10.0.0.2:51000")
        );
        let server = snap.processes.iter().find(|p| p.pid == SERVER).unwrap();
        assert_eq!(server.established, 1);
    }

    #[test]
    fn workers_of_a_shared_or_unseen_listener_have_no_destinations() {
        let raw = vec![
            sock("tcp", "0.0.0.0:8080", None, 1, 1),
            sock("tcp", "10.0.0.1:8080", Some("10.0.0.2:51000"), 2, 1),
        ];
        // Pre-fork: the listener is shared, so it is attributed to neither.
        let shared = snapshot_of(1, raw.clone(), &[(1, &[CLIENT, SERVER]), (2, &[SERVER])]);
        assert!(remotes_of(&shared, SERVER).is_empty());
        // Passed descriptor: the worker never held the listener.
        let unseen = snapshot_of(1, raw, &[(2, &[SERVER])]);
        assert!(remotes_of(&unseen, SERVER).is_empty());
    }

    #[test]
    fn inbound_detection_covers_dual_stack_and_udp_listeners() {
        let raw = vec![
            sock("tcp6", "[::]:8080", None, 1, 1),
            sock(
                "tcp6",
                "[::ffff:10.0.0.1]:8080",
                Some("[::ffff:10.0.0.2]:51000"),
                2,
                1,
            ),
            sock("udp", "10.0.0.1:4433", None, 3, 1),
            sock("udp", "10.0.0.1:4433", Some("10.0.0.2:52000"), 4, 1),
        ];
        let owned: &[(u64, &[u32])] = &[
            (1, &[SERVER]),
            (2, &[SERVER]),
            (3, &[SERVER]),
            (4, &[SERVER]),
        ];
        assert!(remotes_of(&snapshot_of(1, raw, owned), SERVER).is_empty());
    }

    #[test]
    fn unrelated_listeners_do_not_hide_a_destination() {
        let raw = vec![
            sock("tcp", "10.0.0.1:5000", Some("198.51.100.1:443"), 1, 1),
            sock("tcp", "127.0.0.1:5000", None, 2, 1), // other address
            sock("tcp", "0.0.0.0:5000", None, 3, 2),   // other namespace
            sock("udp", "0.0.0.0:5000", None, 4, 1),   // other transport
            sock("tcp", "0.0.0.0:5001", None, 5, 1),   // other port
        ];
        let snap = snapshot_of(1, raw, &[(1, &[CLIENT])]);
        assert_eq!(remotes_of(&snap, CLIENT), ["198.51.100.1:443"]);
    }

    #[test]
    fn reconnecting_client_raises_no_anomaly_against_the_server() {
        let dir = std::env::temp_dir().join(format!("netlens-inbound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::store::Store::at(&dir);
        let now = 10_000_000i64;
        for i in 0..4 {
            // A new temporary source port in every sample.
            let client = format!("10.0.0.2:{}", 51000 + i);
            let raw = vec![
                sock("tcp", "0.0.0.0:8080", None, 1, 1),
                sock("tcp", "10.0.0.1:8080", Some(&client), 2, 1),
            ];
            let snap = snapshot_of(
                now - 4000 + i * 1000,
                raw,
                &[(1, &[SERVER]), (2, &[SERVER])],
            );
            store.append_frame(&Frame::from(&snap)).unwrap();
        }
        let (_, data) = crate::intel::anomalies(&store, 60, None, 2, 50, now);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(data.evaluated_processes, 1);
        assert!(data.anomalies.is_empty(), "{:?}", data.anomalies);
    }

    #[test]
    fn a_udp_socket_on_a_temporary_port_is_not_a_service() {
        let raw = vec![
            sock("udp", "0.0.0.0:40000", None, 1, 1),
            sock("udp", "0.0.0.0:53", None, 2, 1),
            // An explicit TCP listener counts whatever its port.
            sock("tcp", "0.0.0.0:40001", None, 3, 1),
        ];
        let owned: &[(u64, &[u32])] = &[(1, &[SERVER]), (2, &[SERVER]), (3, &[SERVER])];
        let snap = snapshot_of(1, raw, owned);
        let p = &snap.processes[0];
        assert_eq!((p.listening, p.transient_udp), (3, 1));
        assert_eq!(p.listeners, ["0.0.0.0:40001", "0.0.0.0:53"]);
        assert_eq!(p.transient_udp_endpoints, ["0.0.0.0:40000"]);
    }

    #[test]
    fn accepted_connections_stay_inbound_after_the_listener_closes() {
        let listener = sock("tcp", "0.0.0.0:8080", None, 1, 1);
        let accepted = sock("tcp", "10.0.0.1:8080", Some("10.0.0.2:51000"), 2, 1);
        let owned: &[(u64, &[u32])] = &[(1, &[SERVER]), (2, &[SERVER])];
        let mut sampler = Sampler::default();
        let mut sample = |raw| snapshot_with(&mut sampler, 1, raw, owned);
        sample(vec![listener, accepted.clone()]);
        assert!(remotes_of(&sample(vec![accepted.clone()]), SERVER).is_empty());
        assert!(remotes_of(&sample(vec![accepted.clone()]), SERVER).is_empty());
        // Once the connection is gone it is forgotten: nothing else inherits it.
        sample(vec![]);
        assert_eq!(
            remotes_of(&sample(vec![accepted]), SERVER),
            ["10.0.0.2:51000"]
        );
    }

    #[test]
    fn a_restarted_collector_still_knows_accepted_connections() {
        let listener = sock("tcp", "0.0.0.0:8080", None, 1, 1);
        let accepted = sock("tcp", "10.0.0.1:8080", Some("10.0.0.2:51000"), 2, 1);
        let owned: &[(u64, &[u32])] = &[(1, &[SERVER]), (2, &[SERVER])];
        let before = snapshot_of(1, vec![listener, accepted.clone()], owned);
        // Through JSON, as it travels in `latest.json`.
        let json = serde_json::to_string(&before).unwrap();
        let before: Snapshot = serde_json::from_str(&json).unwrap();

        let mut resumed = Sampler::resume(Some(&before));
        let after = snapshot_with(&mut resumed, 2, vec![accepted], owned);
        assert!(remotes_of(&after, SERVER).is_empty());

        // The same inode with another peer is a different connection.
        let other = sock("tcp", "10.0.0.1:8080", Some("10.0.0.9:443"), 2, 1);
        let mut resumed = Sampler::resume(Some(&before));
        let after = snapshot_with(&mut resumed, 2, vec![other], owned);
        assert_eq!(remotes_of(&after, SERVER), ["10.0.0.9:443"]);
    }

    #[test]
    fn parses_the_temporary_port_range() {
        assert_eq!(parse_port_range("32768\t60999\n"), Some(32768..=60999));
        assert_eq!(parse_port_range("garbage"), None);
        assert_eq!(port_range_or_default(Ok("1024 2048".into())), 1024..=2048);
        assert_eq!(
            port_range_or_default(Ok("garbage".into())),
            DEFAULT_EPHEMERAL_PORTS
        );
        assert_eq!(
            port_range_or_default(Err(std::io::ErrorKind::PermissionDenied.into())),
            DEFAULT_EPHEMERAL_PORTS
        );
    }

    #[test]
    fn udp_clients_on_new_ports_raise_no_new_listener() {
        let dir = std::env::temp_dir().join(format!("netlens-udp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = crate::store::Store::at(&dir);
        let now = 10_000_000i64;
        for i in 0..4 {
            let local = format!("0.0.0.0:{}", 40000 + i);
            let raw = vec![sock("udp", &local, None, 1, 1)];
            let snap = snapshot_of(now - 4000 + i * 1000, raw, &[(1, &[CLIENT])]);
            store.append_frame(&Frame::from(&snap)).unwrap();
        }
        let (_, data) = crate::intel::anomalies(&store, 60, None, 2, 50, now);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(data.evaluated_processes, 1);
        assert!(data.anomalies.is_empty(), "{:?}", data.anomalies);
    }

    #[test]
    fn a_process_name_that_is_not_utf8_does_not_hide_the_process() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("netlens-comm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The kernel names a new process after the file it runs.
        let exe = dir.join(std::ffi::OsStr::from_bytes(b"nl\xffsh"));
        std::os::unix::fs::symlink("/bin/sh", &exe).unwrap();
        let mut child = std::process::Command::new(&exe)
            .args(["-c", "echo ready; read line"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // `spawn` can return before the kernel has renamed the new process, so
        // wait until the program itself is running.
        let mut ready = [0u8; 1];
        let started = child.stdout.take().unwrap().read_exact(&mut ready);
        let identity = pid_identity(child.id());
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        started.expect("the helper shell ran");
        let (name, start) = identity.expect("the process has an identity");
        assert!(start > 0);
        assert_eq!(name, "nl\u{fffd}sh");
    }

    /// Not a test: the next one runs this in a child process, which keeps a
    /// socket open after its main thread has exited.
    #[test]
    fn leaderless_process_helper() {
        if std::env::var_os("NETLENS_TEST_LEADERLESS").is_none() {
            return;
        }
        extern "C" fn exit_this_thread(_: libc::c_int) {
            // SAFETY: the raw exit system call ends only the calling thread.
            unsafe { libc::syscall(libc::SYS_exit, 0) };
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pid = std::process::id() as libc::pid_t;
        let handler = exit_this_thread as extern "C" fn(libc::c_int);
        // SAFETY: installs a handler and signals this process's main thread.
        unsafe {
            libc::signal(libc::SIGUSR1, handler as libc::sighandler_t);
            libc::syscall(libc::SYS_tgkill, pid, pid, libc::SIGUSR1);
        }
        std::thread::sleep(std::time::Duration::from_secs(30));
        drop(listener);
    }

    #[test]
    fn a_process_whose_main_thread_exited_still_owns_its_sockets() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "collect::tests::leaderless_process_helper"])
            .env("NETLENS_TEST_LEADERLESS", "1")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let exited = || {
            read_proc_text(format!("/proc/{pid}/stat"))
                .is_ok_and(|stat| parse_state_stat(&stat) == Some('Z'))
        };
        for _ in 0..500 {
            if exited() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let leaderless = exited();
        let scan = scan_fds(effective_uid());
        let namespace = scan.pid_netns.get(&pid).copied();
        let sockets = scan
            .owners
            .values()
            .flatten()
            .filter(|(owner, _, _)| *owner == pid)
            .count();
        let _ = child.kill();
        let _ = child.wait();
        assert!(leaderless, "the helper's main thread did not exit");
        assert!(sockets > 0, "its listener has no owner");
        let (netns, start) = namespace.expect("its namespace is known");
        assert!(netns > 0 && start > 0);
    }
}
