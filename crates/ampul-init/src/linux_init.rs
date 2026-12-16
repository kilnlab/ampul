use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ampul_core::proto::{
    MAX_CHUNK_BYTES, PtySize, StreamKind, VSOCK_RPC_PORT, WireEnvelope, WireMessage, read_frame,
    write_frame,
};
use serde::{Deserialize, Serialize};

use crate::resolve_root_path;

const AF_VSOCK: c_int = 40;
const VMADDR_CID_ANY: u32 = u32::MAX;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

// Linux capabilities permanently dropped for workload processes (even if uid==0).
const DROPPED_CAPS: &[c_int] = &[
    12, // CAP_NET_ADMIN
    13, // CAP_NET_RAW
    16, // CAP_SYS_MODULE
    17, // CAP_SYS_RAWIO
    18, // CAP_SYS_CHROOT
    19, // CAP_SYS_PTRACE
    21, // CAP_SYS_ADMIN
    22, // CAP_SYS_BOOT
    27, // CAP_MKNOD
];

#[repr(C)]
struct SockAddrVm {
    svm_family: u16,
    svm_reserved1: u16,
    svm_port: u32,
    svm_cid: u32,
    svm_flags: u8,
    svm_zero: [u8; 3],
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

#[repr(C)]
struct RandPoolInfo {
    entropy_count: c_int,
    buf_size: c_int,
    buf: [u32; 16],
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum SupRequest {
    Spawn {
        exec_id: u64,
        uid: u32,
        gid: u32,
        workdir: String,
        argv: Vec<String>,
        env: Vec<String>,
        is_pty: bool,
        allow_root: bool,
    },
    Signal {
        exec_id: u64,
        signal: i32,
    },
    PollExit {
        exec_id: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SupResponse {
    Spawned { pid: i32 },
    Signaled,
    Exited { exit_code: i32, signal: Option<i32> },
    StillRunning,
    Error { message: String },
}

struct ExecControl {
    stdin_fd: Option<File>,
    is_pty: bool,
}

struct SessionState {
    active_root: String,
    disk_mounted: bool,
    eth0_up: bool,
    init_ready_us: u64,
    dirty_gen: AtomicU64,
    supervisor: Mutex<File>,
    execs: Mutex<HashMap<u64, ExecControl>>,
    ports: Mutex<HashMap<u64, TcpStream>>,
}

fn log_console(msg: &str) {
    let _ = std::io::stdout().write_all(msg.as_bytes());
    let _ = std::io::stdout().write_all(b"\n");
    let _ = std::io::stdout().flush();
}

fn mount_fs(
    src: &str,
    target: &str,
    fstype: &str,
    flags: c_ulong,
    data: Option<&str>,
) -> Result<(), String> {
    let _ = fs::create_dir_all(target);
    let c_src = CString::new(src).map_err(|e| e.to_string())?;
    let c_tgt = CString::new(target).map_err(|e| e.to_string())?;
    let c_fs = CString::new(fstype).map_err(|e| e.to_string())?;
    let c_data = data.map(|d| CString::new(d).unwrap_or_default());
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |c| c.as_ptr().cast::<c_void>());
    let rc = unsafe {
        libc::mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(format!("mount({src} -> {target}, {fstype}) failed: {e}"));
    }
    Ok(())
}

fn bind_file(src: &str, dst: &str) {
    if let Some(p) = Path::new(dst).parent() {
        let _ = fs::create_dir_all(p);
    }
    if !Path::new(dst).exists() {
        let _ = File::create(dst);
    }
    let _ = mount_fs(src, dst, "", libc::MS_BIND as c_ulong, None);
}

fn read_vda_sectors_written() -> u64 {
    let Ok(text) = fs::read_to_string("/sys/block/vda/stat") else {
        return 0;
    };
    let fields: Vec<&str> = text.split_whitespace().collect();
    // /sys/block/<dev>/stat field 6 (0-based) = sectors written
    fields
        .get(6)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn sync_root_fs(root: &str) {
    if let Ok(f) = File::open(root) {
        unsafe {
            libc::syncfs(f.as_raw_fd());
        }
    } else {
        unsafe {
            libc::sync();
        }
    }
}

fn make_sockaddr_in(ip: [u8; 4]) -> libc::sockaddr {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(ip),
    };
    unsafe { std::mem::transmute(sa) }
}

fn set_iface_ipv4(fd: c_int, name: &str, ip: [u8; 4], mask: [u8; 4]) -> Result<(), String> {
    #[repr(C)]
    struct IfReqAddr {
        ifr_name: [c_char; libc::IFNAMSIZ],
        ifr_addr: libc::sockaddr,
    }
    #[repr(C)]
    struct IfReqFlags {
        ifr_name: [c_char; libc::IFNAMSIZ],
        ifr_flags: i16,
        _pad: [u8; 22],
    }

    let mut ifr_name = [0 as c_char; libc::IFNAMSIZ];
    for (i, b) in name.bytes().take(libc::IFNAMSIZ - 1).enumerate() {
        ifr_name[i] = b as c_char;
    }

    let mut fl = IfReqFlags {
        ifr_name,
        ifr_flags: (libc::IFF_UP | libc::IFF_RUNNING) as i16,
        _pad: [0; 22],
    };
    if unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &mut fl) } != 0 {
        return Err(format!(
            "SIOCSIFFLAGS({name}): {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut addr = IfReqAddr {
        ifr_name,
        ifr_addr: make_sockaddr_in(ip),
    };
    if unsafe { libc::ioctl(fd, libc::SIOCSIFADDR as _, &mut addr) } != 0 {
        return Err(format!(
            "SIOCSIFADDR({name}): {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut nm = IfReqAddr {
        ifr_name,
        ifr_addr: make_sockaddr_in(mask),
    };
    if unsafe { libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &mut nm) } != 0 {
        return Err(format!(
            "SIOCSIFNETMASK({name}): {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn add_default_gw(fd: c_int, dev: &str, gw: [u8; 4]) -> Result<(), String> {
    let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
    rt.rt_dst = make_sockaddr_in([0, 0, 0, 0]);
    rt.rt_genmask = make_sockaddr_in([0, 0, 0, 0]);
    rt.rt_gateway = make_sockaddr_in(gw);
    rt.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    let c_dev = CString::new(dev).map_err(|e| e.to_string())?;
    rt.rt_dev = c_dev.as_ptr() as *mut c_char;
    if unsafe { libc::ioctl(fd, libc::SIOCADDRT as _, &mut rt) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(format!("SIOCADDRT: {err}"));
        }
    }
    Ok(())
}

fn configure_network(
    ip: [u8; 4],
    mask: [u8; 4],
    gw: [u8; 4],
    dns: Option<[u8; 4]>,
    root: &str,
) -> Result<bool, String> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_INET): {}",
            std::io::Error::last_os_error()
        ));
    }
    let res = (|| -> Result<bool, String> {
        set_iface_ipv4(fd, "lo", [127, 0, 0, 1], [255, 0, 0, 0])?;
        if set_iface_ipv4(fd, "eth0", ip, mask).is_ok() {
            add_default_gw(fd, "eth0", gw)?;
            if let Some(d) = dns {
                let resolv = Path::new(root).join("etc/resolv.conf");
                if let Some(p) = resolv.parent() {
                    let _ = fs::create_dir_all(p);
                }
                let _ = fs::write(
                    &resolv,
                    format!("nameserver {}.{}.{}.{}\n", d[0], d[1], d[2], d[3]),
                );
            }
            Ok(true)
        } else {
            Ok(false)
        }
    })();
    unsafe { libc::close(fd) };
    res
}

fn check_userfaultfd() -> bool {
    let fd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if fd >= 0 {
        unsafe { libc::close(fd as c_int) };
        true
    } else {
        false
    }
}

fn guest_uname() -> String {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return "unknown".into();
    }
    let to_s = |arr: &[c_char]| -> String {
        unsafe { std::ffi::CStr::from_ptr(arr.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    format!(
        "{} {} {}",
        to_s(&u.sysname),
        to_s(&u.release),
        to_s(&u.machine)
    )
}

fn listen_vsock(port: u32) -> Result<c_int, String> {
    let fd = unsafe { libc::socket(AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "socket(AF_VSOCK): {}",
            std::io::Error::last_os_error()
        ));
    }
    let sa = SockAddrVm {
        svm_family: AF_VSOCK as u16,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: VMADDR_CID_ANY,
        svm_flags: 0,
        svm_zero: [0; 3],
    };
    if unsafe {
        libc::bind(
            fd,
            (&sa as *const SockAddrVm).cast::<libc::sockaddr>(),
            std::mem::size_of::<SockAddrVm>() as libc::socklen_t,
        )
    } != 0
    {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("bind(AF_VSOCK, {port}): {e}"));
    }
    if unsafe { libc::listen(fd, 16) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(format!("listen(AF_VSOCK): {e}"));
    }
    Ok(fd)
}

// ============================================================================
// SCM_RIGHTS IPC between root PID 1 (ampul-init) and isolated workload namespace
// supervisor (CLONE_NEWPID | CLONE_NEWNS + chroot + fresh /proc + non-dumpable).
// ============================================================================

fn send_msg_with_fds(sock: RawFd, data: &[u8], fds: &[RawFd]) -> Result<(), String> {
    let mut len_and_data = Vec::with_capacity(4 + data.len());
    len_and_data.extend_from_slice(&(data.len() as u32).to_le_bytes());
    len_and_data.extend_from_slice(data);

    let mut iov = libc::iovec {
        iov_base: len_and_data.as_mut_ptr().cast::<c_void>(),
        iov_len: len_and_data.len(),
    };

    let cmsg_space = if fds.is_empty() {
        0
    } else {
        unsafe { libc::CMSG_SPACE(std::mem::size_of_val(fds) as u32) as usize }
    };
    let mut cmsg_buf = vec![0u8; cmsg_space];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = cmsg_space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(fds) as u32) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                std::mem::size_of_val(fds),
            );
        }
    }

    let n = unsafe { libc::sendmsg(sock, &msg, 0) };
    if n < 0 {
        return Err(format!("sendmsg: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn recv_msg_with_fds(sock: RawFd) -> Result<(Vec<u8>, Vec<RawFd>), String> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((std::mem::size_of::<RawFd>() * 4) as u32) as usize };
    let mut cmsg_buf = vec![0u8; cmsg_space];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<c_void>();
    msg.msg_controllen = cmsg_space as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        return Err(format!("recvmsg: {}", std::io::Error::last_os_error()));
    }
    let n = n as usize;
    if n < 4 {
        return Err("short ipc frame".into());
    }
    let expected = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let mut payload = buf[4..n].to_vec();
    while payload.len() < expected {
        let mut rem = vec![0u8; expected - payload.len()];
        let r = unsafe { libc::read(sock, rem.as_mut_ptr().cast(), rem.len()) };
        if r <= 0 {
            return Err("ipc eof".into());
        }
        payload.extend_from_slice(&rem[..r as usize]);
    }
    payload.truncate(expected);

    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data_len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let count = data_len / std::mem::size_of::<RawFd>();
                let ptr = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for i in 0..count {
                    fds.push(std::ptr::read_unaligned(ptr.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((payload, fds))
}

fn send_sup_rpc(sup: &mut File, req: &SupRequest, fds: &[RawFd]) -> Result<SupResponse, String> {
    let raw = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    send_msg_with_fds(sup.as_raw_fd(), &raw, fds)?;
    let (resp_raw, _) = recv_msg_with_fds(sup.as_raw_fd())?;
    serde_json::from_slice(&resp_raw).map_err(|e| format!("decode sup resp: {e}"))
}

fn spawn_workload_supervisor(root: &str) -> Result<File, String> {
    let mut sv = [0 as c_int; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(format!("socketpair: {}", std::io::Error::last_os_error()));
    }

    let c_root = CString::new(root).map_err(|e| e.to_string())?;
    let outer = unsafe { libc::fork() };
    if outer < 0 {
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        return Err("fork outer supervisor failed".into());
    }
    if outer == 0 {
        unsafe {
            libc::close(sv[0]);
            if libc::unshare(libc::CLONE_NEWPID | libc::CLONE_NEWNS) != 0 {
                libc::_exit(121);
            }
            let inner = libc::fork();
            if inner < 0 {
                libc::_exit(122);
            }
            if inner > 0 {
                // Outer helper waits for inner PID-1 supervisor so it never orphans.
                let mut st: c_int = 0;
                libc::waitpid(inner, &mut st, 0);
                libc::_exit(0);
            }

            // Inside new PID=1 + new Mount NS: isolate rootfs and mount private /proc.
            let c_slash = CString::new("/").unwrap();
            let _ = libc::mount(
                std::ptr::null(),
                c_slash.as_ptr(),
                std::ptr::null(),
                (libc::MS_REC | libc::MS_PRIVATE) as c_ulong,
                std::ptr::null(),
            );
            if libc::chroot(c_root.as_ptr()) != 0 {
                libc::_exit(123);
            }
            if libc::chdir(c_slash.as_ptr()) != 0 {
                libc::_exit(124);
            }
            let _ = fs::create_dir_all("/proc");
            let c_proc = CString::new("/proc").unwrap();
            let c_proc_fs = CString::new("proc").unwrap();
            let _ = libc::mount(
                c_proc_fs.as_ptr(),
                c_proc.as_ptr(),
                c_proc_fs.as_ptr(),
                (libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as c_ulong,
                std::ptr::null(),
            );
            // Make PID 1 non-dumpable so non-root workloads get EACCES on /proc/1/fd & /proc/1/mem!
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
        supervisor_loop(sv[1]);
        unsafe { libc::_exit(0) };
    }

    unsafe { libc::close(sv[1]) };
    Ok(unsafe { File::from_raw_fd(sv[0]) })
}

fn supervisor_loop(sock: RawFd) {
    let mut pid_by_exec: HashMap<u64, i32> = HashMap::new();
    let mut exec_by_pid: HashMap<i32, u64> = HashMap::new();
    let mut exited: HashMap<u64, (i32, Option<i32>)> = HashMap::new();

    let reap_all = |pid_by_exec: &mut HashMap<u64, i32>,
                    exec_by_pid: &mut HashMap<i32, u64>,
                    exited: &mut HashMap<u64, (i32, Option<i32>)>| {
        loop {
            let mut st: c_int = 0;
            let p = unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) };
            if p <= 0 {
                break;
            }
            if let Some(eid) = exec_by_pid.remove(&p) {
                pid_by_exec.remove(&eid);
                let (code, sig) = if libc::WIFEXITED(st) {
                    (libc::WEXITSTATUS(st), None)
                } else {
                    let s = libc::WTERMSIG(st);
                    (128 + s, Some(s))
                };
                exited.insert(eid, (code, sig));
            }
        }
    };

    loop {
        reap_all(&mut pid_by_exec, &mut exec_by_pid, &mut exited);
        let (raw, fds) = match recv_msg_with_fds(sock) {
            Ok(v) => v,
            Err(_) => break,
        };
        reap_all(&mut pid_by_exec, &mut exec_by_pid, &mut exited);

        let req: SupRequest = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                for fd in fds {
                    unsafe { libc::close(fd) };
                }
                let _ = send_sup_reply(
                    sock,
                    &SupResponse::Error {
                        message: e.to_string(),
                    },
                );
                continue;
            }
        };

        let resp = match req {
            SupRequest::Spawn {
                exec_id,
                uid,
                gid,
                workdir,
                argv,
                env,
                is_pty,
                allow_root,
            } => {
                if argv.is_empty() || fds.len() < 3 {
                    for fd in fds {
                        unsafe { libc::close(fd) };
                    }
                    SupResponse::Error {
                        message: "empty argv or missing stdio fds".into(),
                    }
                } else {
                    match fork_isolated_child(SpawnParams {
                        uid,
                        gid,
                        workdir: &workdir,
                        argv: &argv,
                        env: &env,
                        is_pty,
                        allow_root,
                        stdio_fds: [fds[0], fds[1], fds[2]],
                    }) {
                        Ok(pid) => {
                            for fd in fds {
                                unsafe { libc::close(fd) };
                            }
                            pid_by_exec.insert(exec_id, pid);
                            exec_by_pid.insert(pid, exec_id);
                            SupResponse::Spawned { pid }
                        }
                        Err(e) => {
                            for fd in fds {
                                unsafe { libc::close(fd) };
                            }
                            SupResponse::Error { message: e }
                        }
                    }
                }
            }
            SupRequest::Signal { exec_id, signal } => {
                if let Some(&pid) = pid_by_exec.get(&exec_id) {
                    // Signal the entire process group of this command, leaving sibling services untouched.
                    unsafe {
                        libc::kill(-pid, signal);
                        libc::kill(pid, signal);
                    }
                }
                SupResponse::Signaled
            }
            SupRequest::PollExit { exec_id } => {
                if let Some((exit_code, signal)) = exited.remove(&exec_id) {
                    SupResponse::Exited { exit_code, signal }
                } else if pid_by_exec.contains_key(&exec_id) {
                    SupResponse::StillRunning
                } else {
                    SupResponse::Exited {
                        exit_code: -1,
                        signal: None,
                    }
                }
            }
        };
        if send_sup_reply(sock, &resp).is_err() {
            break;
        }
    }
}

fn send_sup_reply(sock: RawFd, resp: &SupResponse) -> Result<(), String> {
    let raw = serde_json::to_vec(resp).map_err(|e| e.to_string())?;
    send_msg_with_fds(sock, &raw, &[])
}

fn resolve_executable(program: &str, env: &[String]) -> String {
    if program.contains('/') {
        return program.to_string();
    }
    let path_val = env
        .iter()
        .find_map(|e| e.strip_prefix("PATH="))
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    for dir in path_val.split(':') {
        if dir.is_empty() {
            continue;
        }
        let cand = format!("{dir}/{program}");
        if Path::new(&cand).is_file() {
            return cand;
        }
    }
    program.to_string()
}

fn drop_dangerous_capabilities() {
    for &cap in DROPPED_CAPS {
        unsafe {
            libc::prctl(libc::PR_CAPBSET_DROP, cap as c_ulong, 0, 0, 0);
        }
    }
    // Clear dropped caps from effective, permitted, and inheritable sets via capget/capset.
    let mut hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capget,
            (&mut hdr as *mut CapUserHeader).cast::<c_void>(),
            data.as_mut_ptr().cast::<c_void>(),
        )
    };
    if rc == 0 {
        let mut mask0 = 0u32;
        let mut mask1 = 0u32;
        for &cap in DROPPED_CAPS {
            if cap < 32 {
                mask0 |= 1u32 << (cap as u32);
            } else if cap < 64 {
                mask1 |= 1u32 << ((cap - 32) as u32);
            }
        }
        data[0].effective &= !mask0;
        data[0].permitted &= !mask0;
        data[0].inheritable &= !mask0;
        data[1].effective &= !mask1;
        data[1].permitted &= !mask1;
        data[1].inheritable &= !mask1;
        unsafe {
            libc::syscall(
                libc::SYS_capset,
                (&mut hdr as *mut CapUserHeader).cast::<c_void>(),
                data.as_ptr().cast::<c_void>(),
            );
        }
    }
}

struct SpawnParams<'a> {
    uid: u32,
    gid: u32,
    workdir: &'a str,
    argv: &'a [String],
    env: &'a [String],
    is_pty: bool,
    allow_root: bool,
    stdio_fds: [RawFd; 3],
}

fn fork_isolated_child(params: SpawnParams<'_>) -> Result<i32, String> {
    let SpawnParams {
        uid,
        gid,
        workdir,
        argv,
        env,
        is_pty,
        allow_root,
        stdio_fds,
    } = params;
    let mut eff_env = env.to_vec();
    if !eff_env.iter().any(|e| e.starts_with("PATH=")) {
        eff_env
            .push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
    }
    if is_pty && !eff_env.iter().any(|e| e.starts_with("TERM=")) {
        eff_env.push("TERM=xterm-256color".to_string());
    }

    let exec_path = resolve_executable(&argv[0], &eff_env);
    let c_exec = CString::new(exec_path).map_err(|e| e.to_string())?;
    let c_wd = CString::new(workdir).map_err(|e| e.to_string())?;
    let c_slash = CString::new("/").map_err(|e| e.to_string())?;
    let c_argv: Vec<CString> = argv
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mut argv_ptrs: Vec<*const c_char> = c_argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let c_env: Vec<CString> = eff_env
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mut env_ptrs: Vec<*const c_char> = c_env.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    let eff_uid = if uid == 0 && !allow_root { 1000 } else { uid };
    let eff_gid = if gid == 0 && !allow_root { 1000 } else { gid };

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        unsafe {
            libc::setsid();
            libc::dup2(stdio_fds[0], 0);
            libc::dup2(stdio_fds[1], 1);
            libc::dup2(stdio_fds[2], 2);
            if is_pty {
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            }
            for fd in 3..1024 {
                libc::close(fd);
            }
            if libc::chdir(c_wd.as_ptr()) != 0 {
                let _ = libc::chdir(c_slash.as_ptr());
            }
            drop_dangerous_capabilities();
            if eff_gid != 0 || eff_uid != 0 {
                let _ = libc::setgroups(0, std::ptr::null());
                if libc::setresgid(eff_gid, eff_gid, eff_gid) != 0 {
                    libc::_exit(125);
                }
                if libc::setresuid(eff_uid, eff_uid, eff_uid) != 0 {
                    libc::_exit(126);
                }
            }
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            libc::execve(c_exec.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
            libc::_exit(127);
        }
    }
    Ok(pid)
}

fn open_pty_pair(root: &str, size: PtySize) -> Result<(File, File), String> {
    let ptmx_path = format!("{root}/dev/ptmx");
    let c_ptmx = CString::new(ptmx_path.as_str()).map_err(|e| e.to_string())?;
    let master = unsafe {
        libc::open(
            c_ptmx.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if master < 0 {
        return Err(format!("open ptmx: {}", std::io::Error::last_os_error()));
    }
    let unlock: c_int = 0;
    if unsafe { libc::ioctl(master, libc::TIOCSPTLCK as _, &unlock) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(master) };
        return Err(format!("TIOCSPTLCK: {e}"));
    }
    let mut pty_num: u32 = 0;
    if unsafe { libc::ioctl(master, libc::TIOCGPTN as _, &mut pty_num) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(master) };
        return Err(format!("TIOCGPTN: {e}"));
    }
    let ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        libc::ioctl(master, libc::TIOCSWINSZ as _, &ws);
    }
    let slave_path = format!("{root}/dev/pts/{pty_num}");
    let c_slave = CString::new(slave_path.as_str()).map_err(|e| e.to_string())?;
    let slave = unsafe {
        libc::open(
            c_slave.as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    if slave < 0 {
        let e = std::io::Error::last_os_error();
        unsafe { libc::close(master) };
        return Err(format!("open slave {slave_path}: {e}"));
    }
    Ok(unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) })
}

fn send_host_frame(
    writer: &Arc<Mutex<File>>,
    id: u64,
    msg: WireMessage,
    payload: &[u8],
) -> Result<(), String> {
    let mut guard = writer
        .lock()
        .map_err(|_| "writer lock poisoned".to_string())?;
    write_frame(&mut *guard, &WireEnvelope { id, msg }, payload)
}

fn start_exec(state: Arc<SessionState>, writer: Arc<Mutex<File>>, req_id: u64, params: ExecParams) {
    let sectors_before = read_vda_sectors_written();
    let started = Instant::now();

    let spawn_result = if let Some(pty_sz) = params.pty {
        match open_pty_pair(&state.active_root, pty_sz) {
            Ok((master, slave)) => {
                let sfd = slave.as_raw_fd();
                let res = {
                    let mut sup = state.supervisor.lock().unwrap();
                    send_sup_rpc(
                        &mut sup,
                        &SupRequest::Spawn {
                            exec_id: req_id,
                            uid: params.uid,
                            gid: params.gid,
                            workdir: params.workdir,
                            argv: params.argv,
                            env: params.env,
                            is_pty: true,
                            allow_root: params.allow_root,
                        },
                        &[sfd, sfd, sfd],
                    )
                };
                drop(slave);
                match res {
                    Ok(SupResponse::Spawned { .. }) => {
                        let master_w = master.try_clone().ok();
                        Ok((master_w, Some(master), None, true))
                    }
                    Ok(SupResponse::Error { message }) => Err(message),
                    Ok(_) => Err("unexpected supervisor response".into()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    } else {
        let mut in_p = [0 as c_int; 2];
        let mut out_p = [0 as c_int; 2];
        let mut err_p = [0 as c_int; 2];
        let pipes_ok = unsafe {
            libc::pipe2(in_p.as_mut_ptr(), libc::O_CLOEXEC) == 0
                && libc::pipe2(out_p.as_mut_ptr(), libc::O_CLOEXEC) == 0
                && libc::pipe2(err_p.as_mut_ptr(), libc::O_CLOEXEC) == 0
        };
        if !pipes_ok {
            Err("pipe2 failed".into())
        } else {
            let res = {
                let mut sup = state.supervisor.lock().unwrap();
                send_sup_rpc(
                    &mut sup,
                    &SupRequest::Spawn {
                        exec_id: req_id,
                        uid: params.uid,
                        gid: params.gid,
                        workdir: params.workdir,
                        argv: params.argv,
                        env: params.env,
                        is_pty: false,
                        allow_root: params.allow_root,
                    },
                    &[in_p[0], out_p[1], err_p[1]],
                )
            };
            unsafe {
                libc::close(in_p[0]);
                libc::close(out_p[1]);
                libc::close(err_p[1]);
            }
            match res {
                Ok(SupResponse::Spawned { .. }) => unsafe {
                    Ok((
                        Some(File::from_raw_fd(in_p[1])),
                        Some(File::from_raw_fd(out_p[0])),
                        Some(File::from_raw_fd(err_p[0])),
                        false,
                    ))
                },
                Ok(SupResponse::Error { message }) => {
                    unsafe {
                        libc::close(in_p[1]);
                        libc::close(out_p[0]);
                        libc::close(err_p[0]);
                    }
                    Err(message)
                }
                Ok(_) => {
                    unsafe {
                        libc::close(in_p[1]);
                        libc::close(out_p[0]);
                        libc::close(err_p[0]);
                    }
                    Err("unexpected supervisor response".into())
                }
                Err(e) => {
                    unsafe {
                        libc::close(in_p[1]);
                        libc::close(out_p[0]);
                        libc::close(err_p[0]);
                    }
                    Err(e)
                }
            }
        }
    };

    let (stdin_opt, out_reader, err_reader, is_pty) = match spawn_result {
        Ok(v) => v,
        Err(e) => {
            let _ = send_host_frame(&writer, req_id, WireMessage::Err { message: e }, &[]);
            return;
        }
    };

    {
        let mut execs = state.execs.lock().unwrap();
        execs.insert(
            req_id,
            ExecControl {
                stdin_fd: stdin_opt,
                is_pty,
            },
        );
    }

    // Stream stdout (or PTY master) chunks live over vsock.
    let out_handle = out_reader.map(|mut f| {
        let w = Arc::clone(&writer);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_CHUNK_BYTES];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_host_frame(
                            &w,
                            req_id,
                            WireMessage::ExecChunk {
                                stream: StreamKind::Stdout,
                                eof: false,
                            },
                            &buf[..n],
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_host_frame(
                &w,
                req_id,
                WireMessage::ExecChunk {
                    stream: StreamKind::Stdout,
                    eof: true,
                },
                &[],
            );
        })
    });

    // Stream stderr chunks live over vsock (for non-PTY commands).
    let err_handle = err_reader.map(|mut f| {
        let w = Arc::clone(&writer);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; MAX_CHUNK_BYTES];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if send_host_frame(
                            &w,
                            req_id,
                            WireMessage::ExecChunk {
                                stream: StreamKind::Stderr,
                                eof: false,
                            },
                            &buf[..n],
                        )
                        .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = send_host_frame(
                &w,
                req_id,
                WireMessage::ExecChunk {
                    stream: StreamKind::Stderr,
                    eof: true,
                },
                &[],
            );
        })
    });

    // Wait for process exit with optional per-command SIGINT -> SIGKILL timeout enforcement.
    let state_w = Arc::clone(&state);
    let writer_w = Arc::clone(&writer);
    let timeout = params.timeout_ms.map(Duration::from_millis);
    std::thread::spawn(move || {
        let mut timed_out = false;
        let mut sent_sigint = false;
        let mut sigint_at: Option<Instant> = None;

        let (exit_code, signal) = loop {
            let poll = {
                let mut sup = state_w.supervisor.lock().unwrap();
                send_sup_rpc(&mut sup, &SupRequest::PollExit { exec_id: req_id }, &[])
            };
            match poll {
                Ok(SupResponse::Exited { exit_code, signal }) => break (exit_code, signal),
                Ok(SupResponse::StillRunning) => {}
                _ => break (-1, None),
            }

            if let Some(lim) = timeout {
                if !sent_sigint && started.elapsed() >= lim {
                    timed_out = true;
                    sent_sigint = true;
                    sigint_at = Some(Instant::now());
                    let mut sup = state_w.supervisor.lock().unwrap();
                    let _ = send_sup_rpc(
                        &mut sup,
                        &SupRequest::Signal {
                            exec_id: req_id,
                            signal: libc::SIGINT,
                        },
                        &[],
                    );
                } else if let Some(t_int) = sigint_at {
                    if t_int.elapsed() >= Duration::from_millis(150) {
                        let mut sup = state_w.supervisor.lock().unwrap();
                        let _ = send_sup_rpc(
                            &mut sup,
                            &SupRequest::Signal {
                                exec_id: req_id,
                                signal: libc::SIGKILL,
                            },
                            &[],
                        );
                        sigint_at = None;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        };

        {
            let mut execs = state_w.execs.lock().unwrap();
            execs.remove(&req_id);
        }

        // Wait briefly for stdout/stderr readers to drain final bytes.
        if let Some(h) = out_handle {
            let _ = h.join();
        }
        if let Some(h) = err_handle {
            let _ = h.join();
        }

        if state_w.disk_mounted {
            sync_root_fs(&state_w.active_root);
        }
        let sectors_after = read_vda_sectors_written();
        let fs_dirty = sectors_after > sectors_before;
        let dirty_gen = if fs_dirty {
            state_w.dirty_gen.fetch_add(1, Ordering::SeqCst) + 1
        } else {
            state_w.dirty_gen.load(Ordering::SeqCst)
        };
        let duration_us = started.elapsed().as_micros() as u64;

        let _ = send_host_frame(
            &writer_w,
            req_id,
            WireMessage::ExecExit {
                exit_code,
                signal,
                timed_out,
                duration_us,
                fs_dirty,
                dirty_gen,
            },
            &[],
        );
    });
}

struct ExecParams {
    uid: u32,
    gid: u32,
    workdir: String,
    argv: Vec<String>,
    env: Vec<String>,
    pty: Option<PtySize>,
    timeout_ms: Option<u64>,
    allow_root: bool,
}

fn run_tcp_probe(ip_str: &str, port: u16, request: &[u8], timeout_ms: u64) -> WireMessage {
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return WireMessage::Err {
            message: format!("invalid ip '{ip_str}'"),
        };
    };
    let addr = SocketAddrV4::new(ip, port);
    let dur = Duration::from_millis(timeout_ms.clamp(100, 10_000));
    let t0 = Instant::now();
    match TcpStream::connect_timeout(&addr.into(), dur) {
        Ok(mut s) => {
            let _ = s.set_read_timeout(Some(dur));
            let _ = s.set_write_timeout(Some(dur));
            if let Err(e) = s.write_all(request) {
                return WireMessage::Ok {
                    payload: serde_json::json!({
                        "connected": true,
                        "write_err": e.to_string(),
                        "elapsed_ms": t0.elapsed().as_millis() as u64,
                    }),
                };
            }
            let _ = s.shutdown(Shutdown::Write);
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            WireMessage::Ok {
                payload: serde_json::json!({
                    "connected": true,
                    "elapsed_ms": t0.elapsed().as_millis() as u64,
                    "response": String::from_utf8_lossy(&resp),
                }),
            }
        }
        Err(e) => WireMessage::Ok {
            payload: serde_json::json!({
                "connected": false,
                "error": e.to_string(),
                "elapsed_ms": t0.elapsed().as_millis() as u64,
            }),
        },
    }
}

fn run_deltacr_bench(iters: usize) -> WireMessage {
    let iters = iters.clamp(1, 200);
    let mut warm_state = vec![0xA5u8; 4 * 1024 * 1024];
    for i in (0..warm_state.len()).step_by(4096) {
        warm_state[i] = (i & 0xff) as u8;
    }
    let mut lat_us = Vec::with_capacity(iters);
    for idx in 0..iters {
        let mut fds = [0 as c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return WireMessage::Err {
                message: "pipe2 failed".into(),
            };
        }
        let t0 = Instant::now();
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            warm_state[0] = (idx as u8).wrapping_add(1);
            let sum = warm_state[0] as u32 + warm_state[4096] as u32 + warm_state[4_000_000] as u32;
            let bytes = sum.to_le_bytes();
            unsafe {
                libc::write(fds[1], bytes.as_ptr().cast(), 4);
                libc::_exit(0);
            }
        }
        unsafe { libc::close(fds[1]) };
        let mut b = [0u8; 4];
        let mut r = unsafe { File::from_raw_fd(fds[0]) };
        let _ = r.read_exact(&mut b);
        let mut st: c_int = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        lat_us.push(t0.elapsed().as_micros() as u64);
    }
    lat_us.sort_unstable();
    let median_us = lat_us[lat_us.len() / 2];
    let p99_us = lat_us[(lat_us.len() * 99) / 100];
    WireMessage::Ok {
        payload: serde_json::json!({
            "iters": iters,
            "warm_heap_mib": 4,
            "parent_untouched": warm_state[0] == 0,
            "median_us": median_us,
            "p99_us": p99_us,
            "min_us": lat_us[0],
            "max_us": *lat_us.last().unwrap_or(&0),
        }),
    }
}

fn sync_clock(unix_secs: i64, unix_nanos: u32) -> Result<(), String> {
    let ts = libc::timespec {
        tv_sec: unix_secs as _,
        tv_nsec: unix_nanos as _,
    };
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } != 0 {
        return Err(format!(
            "clock_settime: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn reseed_entropy(seed: &[u8]) -> Result<(), String> {
    // RNDADDENTROPY = _IOW('R', 0x03, int[2]) = 0x40085203
    // RNDRESEEDCRNG = _IO('R', 0x07)          = 0x00005207
    const RNDADDENTROPY: c_ulong = 0x4008_5203;
    const RNDRESEEDCRNG: c_ulong = 0x0000_5207;
    let mut f = OpenOptions::new()
        .write(true)
        .open("/dev/urandom")
        .map_err(|e| format!("open /dev/urandom: {e}"))?;
    let mut info = RandPoolInfo {
        entropy_count: ((seed.len().min(64)) * 8) as c_int,
        buf_size: seed.len().min(64) as c_int,
        buf: [0u32; 16],
    };
    for (i, chunk) in seed.chunks(4).take(16).enumerate() {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        info.buf[i] = u32::from_ne_bytes(word);
    }
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), RNDADDENTROPY as _, &info) };
    if rc != 0 {
        f.write_all(seed)
            .map_err(|e| format!("write /dev/urandom: {e}"))?;
    }
    // Critical on Linux 5.18+ / 6.x / 7.x: RNDADDENTROPY mixes into input_pool, while
    // RNDRESEEDCRNG immediately rekeys base_crng so cloned VMs diverge on the very first read.
    let reseed_rc = unsafe { libc::ioctl(f.as_raw_fd(), RNDRESEEDCRNG as _, 0 as c_int) };
    if reseed_rc != 0 {
        return Err(format!(
            "RNDRESEEDCRNG failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn set_file_mtime(path: &Path, secs: i64) {
    let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) else {
        return;
    };
    let times = [
        libc::timespec {
            tv_sec: secs as _,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs as _,
            tv_nsec: 0,
        },
    ];
    unsafe {
        libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0);
    }
}

pub fn run() {
    let boot_t0 = Instant::now();
    let _ = mount_fs("proc", "/proc", "proc", 0, None);
    let _ = mount_fs("sysfs", "/sys", "sysfs", 0, None);
    let _ = mount_fs("devtmpfs", "/dev", "devtmpfs", 0, None);
    let _ = mount_fs("tmpfs", "/run", "tmpfs", 0, None);

    let root_dir = "/mnt/root";
    let disk_mounted = match mount_fs(
        "/dev/vda",
        root_dir,
        "ext4",
        libc::MS_NOATIME as c_ulong,
        None,
    ) {
        Ok(()) => {
            let _ = fs::create_dir_all("/mnt/root/proc");
            let _ = fs::create_dir_all("/mnt/root/dev");
            let _ = fs::create_dir_all("/mnt/root/dev/pts");
            let _ = fs::create_dir_all("/mnt/root/dev/shm");
            let _ = fs::create_dir_all("/mnt/root/tmp");
            let _ = fs::create_dir_all("/mnt/root/run");
            let _ = fs::set_permissions("/mnt/root/tmp", fs::Permissions::from_mode(0o1777));
            bind_file("/dev/null", "/mnt/root/dev/null");
            bind_file("/dev/zero", "/mnt/root/dev/zero");
            bind_file("/dev/urandom", "/mnt/root/dev/urandom");
            bind_file("/dev/random", "/mnt/root/dev/random");
            let _ = mount_fs(
                "devpts",
                "/mnt/root/dev/pts",
                "devpts",
                (libc::MS_NOSUID | libc::MS_NOEXEC) as c_ulong,
                Some("newinstance,ptmxmode=0666,mode=0620"),
            );
            bind_file("/mnt/root/dev/pts/ptmx", "/mnt/root/dev/ptmx");
            let _ = mount_fs(
                "tmpfs",
                "/mnt/root/dev/shm",
                "tmpfs",
                (libc::MS_NOSUID | libc::MS_NODEV) as c_ulong,
                Some("size=64m"),
            );
            true
        }
        Err(e) => {
            log_console(&format!("WARN: ext4 mount failed ({e}), using /run/root"));
            let _ = fs::create_dir_all("/run/root/proc");
            let _ = fs::create_dir_all("/run/root/dev");
            let _ = fs::create_dir_all("/run/root/tmp");
            false
        }
    };
    let active_root = if disk_mounted {
        root_dir.to_string()
    } else {
        "/run/root".to_string()
    };

    let eth0_up = configure_network(
        [10, 0, 2, 15],
        [255, 255, 255, 0],
        [10, 0, 2, 2],
        Some([10, 0, 2, 2]),
        &active_root,
    )
    .unwrap_or(false);

    let supervisor = match spawn_workload_supervisor(&active_root) {
        Ok(f) => f,
        Err(e) => {
            log_console(&format!("FATAL: spawn workload supervisor: {e}"));
            unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) };
            return;
        }
    };

    let lfd = match listen_vsock(VSOCK_RPC_PORT) {
        Ok(fd) => fd,
        Err(e) => {
            log_console(&format!("FATAL: {e}"));
            unsafe { libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF) };
            return;
        }
    };

    let init_ready_us = boot_t0.elapsed().as_micros() as u64;
    let state = Arc::new(SessionState {
        active_root,
        disk_mounted,
        eth0_up,
        init_ready_us,
        dirty_gen: AtomicU64::new(0),
        supervisor: Mutex::new(supervisor),
        execs: Mutex::new(HashMap::new()),
        ports: Mutex::new(HashMap::new()),
    });

    log_console(&format!(
        "AMPUL_INIT_READY disk={} eth0={} init_us={}",
        state.disk_mounted, state.eth0_up, state.init_ready_us
    ));

    loop {
        let cfd = unsafe {
            libc::accept4(
                lfd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_CLOEXEC,
            )
        };
        if cfd < 0 {
            continue;
        }
        let mut reader = unsafe { File::from_raw_fd(cfd) };
        let Ok(writer_file) = reader.try_clone() else {
            continue;
        };
        let writer = Arc::new(Mutex::new(writer_file));
        let mut do_shutdown = false;

        while let Ok((env, payload)) = read_frame(&mut reader) {
            let req_id = env.id;
            match env.msg {
                WireMessage::Ping => {
                    let ram_alive = fs::read_to_string("/run/ram_alive.txt").ok();
                    let now_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Ok {
                            payload: serde_json::json!({
                                "uname": guest_uname(),
                                "disk_mounted": state.disk_mounted,
                                "eth0_up": state.eth0_up,
                                "userfaultfd": check_userfaultfd(),
                                "init_ready_us": state.init_ready_us,
                                "dirty_gen": state.dirty_gen.load(Ordering::SeqCst),
                                "now_secs": now_secs,
                                "ram_alive": ram_alive,
                            }),
                        },
                        &[],
                    );
                }
                WireMessage::ExecStart {
                    uid,
                    gid,
                    workdir,
                    argv,
                    env,
                    pty,
                    timeout_ms,
                    stream_output: _,
                    allow_root,
                } => {
                    start_exec(
                        Arc::clone(&state),
                        Arc::clone(&writer),
                        req_id,
                        ExecParams {
                            uid,
                            gid,
                            workdir,
                            argv,
                            env,
                            pty,
                            timeout_ms,
                            allow_root,
                        },
                    );
                }
                WireMessage::ExecStdin { target_id, eof } => {
                    let mut execs = state.execs.lock().unwrap();
                    if let Some(ctrl) = execs.get_mut(&target_id) {
                        if let Some(ref mut f) = ctrl.stdin_fd {
                            if !payload.is_empty() {
                                let _ = f.write_all(&payload);
                                let _ = f.flush();
                            }
                        }
                        if eof {
                            ctrl.stdin_fd = None;
                        }
                    }
                }
                WireMessage::ExecResize {
                    target_id,
                    cols,
                    rows,
                } => {
                    let execs = state.execs.lock().unwrap();
                    if let Some(ctrl) = execs.get(&target_id) {
                        if ctrl.is_pty {
                            if let Some(ref f) = ctrl.stdin_fd {
                                let ws = libc::winsize {
                                    ws_row: rows,
                                    ws_col: cols,
                                    ws_xpixel: 0,
                                    ws_ypixel: 0,
                                };
                                unsafe {
                                    libc::ioctl(f.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
                                }
                            }
                        }
                    }
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Ok {
                            payload: serde_json::json!({"resized": true, "cols": cols, "rows": rows}),
                        },
                        &[],
                    );
                }
                WireMessage::ExecSignal { target_id, signal } => {
                    let res = {
                        let mut sup = state.supervisor.lock().unwrap();
                        send_sup_rpc(
                            &mut sup,
                            &SupRequest::Signal {
                                exec_id: target_id,
                                signal,
                            },
                            &[],
                        )
                    };
                    let msg = match res {
                        Ok(_) => WireMessage::Ok {
                            payload: serde_json::json!({"signaled": true, "signal": signal}),
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::WriteFile {
                    path,
                    mode,
                    uid,
                    gid,
                    mtime_secs,
                    in_ram_tmpfs,
                } => {
                    let msg = if in_ram_tmpfs {
                        match resolve_root_path("/run", &path) {
                            Ok(full) => {
                                if let Some(p) = full.parent() {
                                    let _ = fs::create_dir_all(p);
                                }
                                match fs::write(&full, &payload) {
                                    Ok(()) => WireMessage::Ok {
                                        payload: serde_json::json!({
                                            "path": path,
                                            "bytes": payload.len(),
                                            "in_ram_tmpfs": true,
                                        }),
                                    },
                                    Err(e) => WireMessage::Err {
                                        message: format!("write ram failed: {e}"),
                                    },
                                }
                            }
                            Err(e) => WireMessage::Err { message: e },
                        }
                    } else {
                        match resolve_root_path(&state.active_root, &path) {
                            Ok(full) => {
                                if let Some(p) = full.parent() {
                                    let _ = fs::create_dir_all(p);
                                }
                                match fs::write(&full, &payload) {
                                    Ok(()) => {
                                        let _ = fs::set_permissions(
                                            &full,
                                            fs::Permissions::from_mode(mode & 0o7777),
                                        );
                                        if let Ok(c_full) =
                                            CString::new(full.to_string_lossy().as_bytes())
                                        {
                                            unsafe {
                                                libc::chown(c_full.as_ptr(), uid, gid);
                                            }
                                        }
                                        if let Some(mt) = mtime_secs {
                                            set_file_mtime(&full, mt);
                                        }
                                        if state.disk_mounted {
                                            sync_root_fs(&state.active_root);
                                        }
                                        let dirty_gen =
                                            state.dirty_gen.fetch_add(1, Ordering::SeqCst) + 1;
                                        let mtime = fs::metadata(&full)
                                            .ok()
                                            .and_then(|m| m.modified().ok())
                                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                            .map(|d| d.as_secs())
                                            .unwrap_or(0);
                                        WireMessage::Ok {
                                            payload: serde_json::json!({
                                                "path": path,
                                                "bytes": payload.len(),
                                                "mtime": mtime,
                                                "dirty_gen": dirty_gen,
                                            }),
                                        }
                                    }
                                    Err(e) => WireMessage::Err {
                                        message: format!("write failed: {e}"),
                                    },
                                }
                            }
                            Err(e) => WireMessage::Err { message: e },
                        }
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::ReadFile {
                    path,
                    offset,
                    max_bytes,
                    in_ram_tmpfs,
                } => {
                    let base = if in_ram_tmpfs {
                        "/run"
                    } else {
                        &state.active_root
                    };
                    match resolve_root_path(base, &path) {
                        Ok(full) => match File::open(&full) {
                            Ok(mut f) => {
                                use std::io::{Seek, SeekFrom};
                                let limit = if max_bytes == 0 {
                                    ampul_core::proto::MAX_FRAME_BYTES - 4096
                                } else {
                                    (max_bytes as usize)
                                        .min(ampul_core::proto::MAX_FRAME_BYTES - 4096)
                                };
                                let total_size = f.metadata().map(|m| m.len()).unwrap_or(0);
                                let _ = f.seek(SeekFrom::Start(offset));
                                let mut buf = vec![0u8; limit];
                                match f.read(&mut buf) {
                                    Ok(n) => {
                                        buf.truncate(n);
                                        let _ = send_host_frame(
                                            &writer,
                                            req_id,
                                            WireMessage::Ok {
                                                payload: serde_json::json!({
                                                    "bytes": n,
                                                    "total_size": total_size,
                                                    "eof": offset + n as u64 >= total_size,
                                                }),
                                            },
                                            &buf,
                                        );
                                    }
                                    Err(e) => {
                                        let _ = send_host_frame(
                                            &writer,
                                            req_id,
                                            WireMessage::Err {
                                                message: format!("read failed: {e}"),
                                            },
                                            &[],
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = send_host_frame(
                                    &writer,
                                    req_id,
                                    WireMessage::Err {
                                        message: format!("open failed: {e}"),
                                    },
                                    &[],
                                );
                            }
                        },
                        Err(e) => {
                            let _ = send_host_frame(
                                &writer,
                                req_id,
                                WireMessage::Err { message: e },
                                &[],
                            );
                        }
                    }
                }
                WireMessage::Stat { path } => {
                    let msg = match resolve_root_path(&state.active_root, &path) {
                        Ok(full) => match fs::symlink_metadata(&full) {
                            Ok(m) => {
                                use std::os::unix::fs::MetadataExt;
                                let mtime = m.mtime();
                                let mtime_nsec = m.mtime_nsec();
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs())
                                    .unwrap_or(0);
                                WireMessage::Ok {
                                    payload: serde_json::json!({
                                        "size": m.len(),
                                        "mode": m.mode() & 0o7777,
                                        "uid": m.uid(),
                                        "gid": m.gid(),
                                        "ino": m.ino(),
                                        "nlink": m.nlink(),
                                        "mtime": mtime,
                                        "mtime_nsec": mtime_nsec,
                                        "is_dir": m.is_dir(),
                                        "is_symlink": m.file_type().is_symlink(),
                                        "now": now,
                                    }),
                                }
                            }
                            Err(e) => WireMessage::Err {
                                message: format!("stat failed: {e}"),
                            },
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::ListDir { path } => {
                    let msg = match resolve_root_path(&state.active_root, &path) {
                        Ok(full) => match fs::read_dir(&full) {
                            Ok(rd) => {
                                let mut names: Vec<String> = rd
                                    .flatten()
                                    .map(|e| e.file_name().to_string_lossy().into_owned())
                                    .collect();
                                names.sort();
                                WireMessage::Ok {
                                    payload: serde_json::json!({ "entries": names }),
                                }
                            }
                            Err(e) => WireMessage::Err {
                                message: format!("read_dir failed: {e}"),
                            },
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::RemovePath { path, recursive } => {
                    let msg = match resolve_root_path(&state.active_root, &path) {
                        Ok(full) => {
                            let res = if recursive {
                                fs::remove_dir_all(&full)
                            } else {
                                fs::remove_file(&full).or_else(|_| fs::remove_dir(&full))
                            };
                            match res {
                                Ok(()) => {
                                    if state.disk_mounted {
                                        sync_root_fs(&state.active_root);
                                    }
                                    let dirty_gen =
                                        state.dirty_gen.fetch_add(1, Ordering::SeqCst) + 1;
                                    WireMessage::Ok {
                                        payload: serde_json::json!({"removed": true, "dirty_gen": dirty_gen}),
                                    }
                                }
                                Err(e) => WireMessage::Err {
                                    message: format!("remove failed: {e}"),
                                },
                            }
                        }
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::SyncTime {
                    unix_secs,
                    unix_nanos,
                } => {
                    let msg = match sync_clock(unix_secs, unix_nanos) {
                        Ok(()) => WireMessage::Ok {
                            payload: serde_json::json!({"synced": true, "unix_secs": unix_secs}),
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::ReseedEntropy => {
                    let msg = match reseed_entropy(&payload) {
                        Ok(()) => WireMessage::Ok {
                            payload: serde_json::json!({"reseeded": true, "bytes": payload.len()}),
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::ConfigureNetwork {
                    ip,
                    mask,
                    gateway,
                    dns,
                } => {
                    let msg = match configure_network(ip, mask, gateway, dns, &state.active_root) {
                        Ok(up) => WireMessage::Ok {
                            payload: serde_json::json!({"eth0_up": up}),
                        },
                        Err(e) => WireMessage::Err { message: e },
                    };
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::DirtyCheck { since_gen } => {
                    let cur = state.dirty_gen.load(Ordering::SeqCst);
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Ok {
                            payload: serde_json::json!({
                                "dirty": cur > since_gen,
                                "dirty_gen": cur,
                                "sectors_written": read_vda_sectors_written(),
                            }),
                        },
                        &[],
                    );
                }
                WireMessage::PrepareSnapshot => {
                    if state.disk_mounted {
                        sync_root_fs(&state.active_root);
                    }
                    unsafe { libc::sync() };
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Ok {
                            payload: serde_json::json!({"ready_for_snapshot": true}),
                        },
                        &[],
                    );
                }
                WireMessage::PortConnect { guest_port } => {
                    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, guest_port);
                    match TcpStream::connect_timeout(&addr.into(), Duration::from_secs(3)) {
                        Ok(stream) => {
                            let Ok(mut rd) = stream.try_clone() else {
                                let _ = send_host_frame(
                                    &writer,
                                    req_id,
                                    WireMessage::Err {
                                        message: "clone tcp stream failed".into(),
                                    },
                                    &[],
                                );
                                continue;
                            };
                            state.ports.lock().unwrap().insert(req_id, stream);
                            let _ = send_host_frame(
                                &writer,
                                req_id,
                                WireMessage::Ok {
                                    payload: serde_json::json!({"stream_id": req_id}),
                                },
                                &[],
                            );
                            let w = Arc::clone(&writer);
                            let st_c = Arc::clone(&state);
                            std::thread::spawn(move || {
                                let mut buf = vec![0u8; MAX_CHUNK_BYTES];
                                loop {
                                    match rd.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if send_host_frame(
                                                &w,
                                                req_id,
                                                WireMessage::PortDataEvent {
                                                    stream_id: req_id,
                                                    eof: false,
                                                },
                                                &buf[..n],
                                            )
                                            .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                                st_c.ports.lock().unwrap().remove(&req_id);
                                let _ = send_host_frame(
                                    &w,
                                    req_id,
                                    WireMessage::PortDataEvent {
                                        stream_id: req_id,
                                        eof: true,
                                    },
                                    &[],
                                );
                            });
                        }
                        Err(e) => {
                            let _ = send_host_frame(
                                &writer,
                                req_id,
                                WireMessage::Err {
                                    message: format!("connect 127.0.0.1:{guest_port}: {e}"),
                                },
                                &[],
                            );
                        }
                    }
                }
                WireMessage::PortData { stream_id, eof } => {
                    let mut ports = state.ports.lock().unwrap();
                    if let Some(s) = ports.get_mut(&stream_id) {
                        if !payload.is_empty() {
                            let _ = s.write_all(&payload);
                        }
                        if eof {
                            let _ = s.shutdown(Shutdown::Write);
                        }
                    }
                }
                WireMessage::PortClose { stream_id } => {
                    state.ports.lock().unwrap().remove(&stream_id);
                }
                WireMessage::TcpProbe {
                    ip,
                    port,
                    timeout_ms,
                } => {
                    let msg = run_tcp_probe(&ip, port, &payload, timeout_ms);
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::DeltacrBench { iters } => {
                    let msg = run_deltacr_bench(iters);
                    let _ = send_host_frame(&writer, req_id, msg, &[]);
                }
                WireMessage::Shutdown => {
                    if state.disk_mounted {
                        sync_root_fs(&state.active_root);
                    }
                    unsafe { libc::sync() };
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Ok {
                            payload: serde_json::json!({"bye": true}),
                        },
                        &[],
                    );
                    do_shutdown = true;
                    break;
                }
                _ => {
                    let _ = send_host_frame(
                        &writer,
                        req_id,
                        WireMessage::Err {
                            message: "unexpected response message sent to guest".into(),
                        },
                        &[],
                    );
                }
            }
        }
        drop(reader);
        drop(writer);
        if do_shutdown {
            break;
        }
    }

    unsafe {
        libc::close(lfd);
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
}
