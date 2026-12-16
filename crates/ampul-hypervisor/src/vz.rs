use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::raw::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use ampul_core::error::{Error, Result};
use ampul_core::proto::{StreamKind, VSOCK_RPC_PORT};
use ampul_core::spec::NetworkMode;
use ampul_core::types::StreamingScrubber;
use ampul_netproxy::{GUEST_PROXY_CA_PATH, NetworkAuditSummary, ZeroExposureProxy};

use crate::mux::{ChunkCallback, ExecOutcome, ExecRequest, VsockMuxClient};
use crate::{LiveSnapshotState, RestoreTiming, SandboxStartConfig};

type Id = *mut c_void;
type Class = *mut c_void;
type Sel = *mut c_void;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Class;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    fn objc_retain(obj: Id) -> Id;
    fn objc_release(obj: Id);
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

struct AutoreleasePool(*mut c_void);

impl AutoreleasePool {
    fn new() -> Self {
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for AutoreleasePool {
    fn drop(&mut self) {
        unsafe { objc_autoreleasePoolPop(self.0) };
    }
}

#[link(name = "System")]
unsafe extern "C" {
    static _NSConcreteStackBlock: c_void;
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_sync_f(queue: *mut c_void, context: *mut c_void, work: extern "C" fn(*mut c_void));
    fn dispatch_release(object: *mut c_void);
}

unsafe fn cls(name: &str) -> Result<Class> {
    let c = CString::new(name).map_err(|e| Error::Hypervisor(e.to_string()))?;
    let p = unsafe { objc_getClass(c.as_ptr()) };
    if p.is_null() {
        return Err(Error::Hypervisor(format!("ObjC class '{name}' not found")));
    }
    Ok(p)
}

unsafe fn sel(name: &str) -> Sel {
    let c = CString::new(name).expect("selector NUL");
    unsafe { sel_registerName(c.as_ptr()) }
}

unsafe fn msg0(obj: Id, s: &str) -> Id {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s))
    }
}

unsafe fn msg1(obj: Id, s: &str, a1: Id) -> Id {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, Id) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s), a1)
    }
}

unsafe fn msg1_void(obj: Id, s: &str, a1: Id) {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, Id) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s), a1);
    }
}

unsafe fn msg1_usize_void(obj: Id, s: &str, a1: usize) {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, usize) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s), a1);
    }
}

unsafe fn msg1_u64_void(obj: Id, s: &str, a1: u64) {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, u64) =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s), a1);
    }
}

unsafe fn msg2(obj: Id, s: &str, a1: Id, a2: Id) -> Id {
    unsafe {
        let f: unsafe extern "C" fn(Id, Sel, Id, Id) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, sel(s), a1, a2)
    }
}

unsafe fn nsstring(s: &str) -> Result<Id> {
    let c = CString::new(s).map_err(|e| Error::Hypervisor(e.to_string()))?;
    let c_str_cls = unsafe { cls("NSString")? };
    Ok(unsafe {
        let f: unsafe extern "C" fn(Class, Sel, *const c_char) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(c_str_cls, sel("stringWithUTF8String:"), c.as_ptr())
    })
}

unsafe fn nsurl_file(p: &Path) -> Result<Id> {
    let p_str = p
        .to_str()
        .ok_or_else(|| Error::InvalidPath(format!("non-utf8 path: {}", p.display())))?;
    let ns = unsafe { nsstring(p_str)? };
    let url_cls = unsafe { cls("NSURL")? };
    Ok(unsafe { msg1(url_cls, "fileURLWithPath:", ns) })
}

unsafe fn nsarray_one(item: Id) -> Result<Id> {
    let arr_cls = unsafe { cls("NSArray")? };
    Ok(unsafe { msg1(arr_cls, "arrayWithObject:", item) })
}

unsafe fn nsfilehandle(fd: c_int, close_on_dealloc: bool) -> Result<Id> {
    let fh_cls = unsafe { cls("NSFileHandle")? };
    Ok(unsafe {
        let alloc = msg0(fh_cls, "alloc");
        let f: unsafe extern "C" fn(Id, Sel, c_int, bool) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(
            alloc,
            sel("initWithFileDescriptor:closeOnDealloc:"),
            fd,
            close_on_dealloc,
        )
    })
}

unsafe fn nsdata_to_vec(nsdata: Id) -> Vec<u8> {
    if nsdata.is_null() {
        return Vec::new();
    }
    unsafe {
        let len_fn: unsafe extern "C" fn(Id, Sel) -> usize =
            std::mem::transmute(objc_msgSend as *const c_void);
        let bytes_fn: unsafe extern "C" fn(Id, Sel) -> *const u8 =
            std::mem::transmute(objc_msgSend as *const c_void);
        let len = len_fn(nsdata, sel("length"));
        if len == 0 {
            return Vec::new();
        }
        let ptr = bytes_fn(nsdata, sel("bytes"));
        if ptr.is_null() {
            return Vec::new();
        }
        std::slice::from_raw_parts(ptr, len).to_vec()
    }
}

unsafe fn vec_to_nsdata(bytes: &[u8]) -> Result<Id> {
    let data_cls = unsafe { cls("NSData")? };
    Ok(unsafe {
        let f: unsafe extern "C" fn(Class, Sel, *const u8, usize) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(
            data_cls,
            sel("dataWithBytes:length:"),
            bytes.as_ptr(),
            bytes.len(),
        )
    })
}

unsafe fn describe_nserror(err: Id) -> String {
    if err.is_null() {
        return "nil".into();
    }
    unsafe {
        let domain = msg0(err, "domain");
        let desc = msg0(err, "localizedDescription");
        let full = msg0(err, "description");
        let code_fn: unsafe extern "C" fn(Id, Sel) -> isize =
            std::mem::transmute(objc_msgSend as *const c_void);
        let code = code_fn(err, sel("code"));
        let utf8_fn: unsafe extern "C" fn(Id, Sel) -> *const c_char =
            std::mem::transmute(objc_msgSend as *const c_void);
        let d_str = if !domain.is_null() {
            CStr::from_ptr(utf8_fn(domain, sel("UTF8String")))
                .to_string_lossy()
                .into_owned()
        } else {
            "?".into()
        };
        let m_str = if !desc.is_null() {
            CStr::from_ptr(utf8_fn(desc, sel("UTF8String")))
                .to_string_lossy()
                .into_owned()
        } else {
            "?".into()
        };
        let f_str = if !full.is_null() {
            CStr::from_ptr(utf8_fn(full, sel("UTF8String")))
                .to_string_lossy()
                .into_owned()
        } else {
            String::new()
        };
        if f_str.is_empty() {
            format!("domain={d_str} code={code} desc=\"{m_str}\"")
        } else {
            format!("domain={d_str} code={code} desc=\"{m_str}\" detail={f_str}")
        }
    }
}

#[repr(C)]
struct BlockDescriptor {
    reserved: usize,
    size: usize,
}

#[repr(C)]
struct ErrBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*mut ErrBlock, Id),
    descriptor: *const BlockDescriptor,
    tx: *mut mpsc::Sender<Result<()>>,
}

static ERR_BLOCK_DESC: BlockDescriptor = BlockDescriptor {
    reserved: 0,
    size: std::mem::size_of::<ErrBlock>(),
};

unsafe extern "C" fn err_block_invoke(blk: *mut ErrBlock, err: Id) {
    let tx = unsafe { Box::from_raw((*blk).tx) };
    if err.is_null() {
        let _ = tx.send(Ok(()));
    } else {
        let msg = unsafe { describe_nserror(err) };
        let _ = tx.send(Err(Error::Hypervisor(msg)));
    }
}

#[repr(C)]
struct ConnBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*mut ConnBlock, Id, Id),
    descriptor: *const BlockDescriptor,
    tx: *mut mpsc::Sender<Result<(Id, c_int)>>,
}

static CONN_BLOCK_DESC: BlockDescriptor = BlockDescriptor {
    reserved: 0,
    size: std::mem::size_of::<ConnBlock>(),
};

unsafe extern "C" fn conn_block_invoke(blk: *mut ConnBlock, conn: Id, err: Id) {
    let tx = unsafe { Box::from_raw((*blk).tx) };
    if !err.is_null() || conn.is_null() {
        let msg = unsafe { describe_nserror(err) };
        let _ = tx.send(Err(Error::Hypervisor(msg)));
    } else {
        unsafe {
            objc_retain(conn);
            let fd_fn: unsafe extern "C" fn(Id, Sel) -> c_int =
                std::mem::transmute(objc_msgSend as *const c_void);
            let fd = fd_fn(conn, sel("fileDescriptor"));
            let _ = tx.send(Ok((conn, fd)));
        }
    }
}

fn dispatch_sync_closure<F: FnOnce()>(queue: *mut c_void, f: F) {
    extern "C" fn trampoline<F: FnOnce()>(ctx: *mut c_void) {
        let opt = unsafe { &mut *(ctx as *mut Option<F>) };
        if let Some(func) = opt.take() {
            func();
        }
    }
    let mut opt = Some(f);
    unsafe {
        dispatch_sync_f(
            queue,
            (&mut opt as *mut Option<F>).cast::<c_void>(),
            trampoline::<F>,
        );
    }
}

fn load_vz_framework() -> Result<()> {
    static LOADED: OnceLock<std::result::Result<(), String>> = OnceLock::new();
    let res = LOADED.get_or_init(|| {
        let fw = CString::new("/System/Library/Frameworks/Virtualization.framework/Virtualization")
            .expect("fw path");
        let h = unsafe { libc::dlopen(fw.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL) };
        if h.is_null() {
            Err("failed to dlopen Apple Virtualization.framework".into())
        } else {
            Ok(())
        }
    });
    res.clone().map_err(Error::Hypervisor)
}

fn current_exe_has_virtualization_entitlement() -> bool {
    static ENTITLED: OnceLock<bool> = OnceLock::new();
    *ENTITLED.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .is_none_or(|p| binary_has_virtualization_entitlement(&p))
    })
}

/// Check whether `binary_path` has the public `com.apple.security.virtualization` entitlement.
pub fn binary_has_virtualization_entitlement(binary_path: &Path) -> bool {
    let Ok(out) = Command::new("/usr/bin/codesign")
        .args(["-d", "--entitlements", "-", "--xml"])
        .arg(binary_path)
        .output()
    else {
        return false;
    };
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    combined.contains("com.apple.security.virtualization")
}

/// Ad-hoc sign `binary_path` with the public `com.apple.security.virtualization` entitlement.
pub fn ad_hoc_sign_virtualization(binary_path: &Path) -> Result<()> {
    let plist_path = std::env::temp_dir().join(format!(
        "ampul-vz-entitlements-{}.plist",
        std::process::id()
    ));
    let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
"#;
    std::fs::write(&plist_path, plist)?;
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-", "--entitlements"])
        .arg(&plist_path)
        .arg(binary_path)
        .output();
    let _ = std::fs::remove_file(&plist_path);
    let out = out.map_err(|e| Error::Hypervisor(format!("codesign invoke failed: {e}")))?;
    if !out.status.success() {
        return Err(Error::Hypervisor(format!(
            "codesign failed for {}: {}",
            binary_path.display(),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Live Apple Silicon `Virtualization.framework` MicroVM session.
pub struct VzVmSession {
    vm: Id,
    queue: *mut c_void,
    machine_id_bytes: Vec<u8>,
    mac_address: String,
    vcpus: u8,
    ram_mib: u32,
    kernel_path: PathBuf,
    initramfs_path: PathBuf,
    disk_path: PathBuf,
    vsock_conn: Option<Id>,
    mux: Option<Arc<VsockMuxClient>>,
    console_stop: Arc<AtomicBool>,
    console_wake_write: Option<c_int>,
    console_thread: Option<std::thread::JoinHandle<()>>,
    net_proxy: Option<ZeroExposureProxy>,
    boot_ready_ms: u64,
    save_restore_supported: bool,
    stopped: bool,
}

// SAFETY: VZVirtualMachine Objective-C calls are strictly serialized on its private GCD serial
// `dispatch_queue_t`, and `VsockMuxClient` is internally thread-safe.
unsafe impl Send for VzVmSession {}

impl VzVmSession {
    pub fn start(cfg: &SandboxStartConfig) -> Result<Self> {
        let _pool = AutoreleasePool::new();
        load_vz_framework()?;
        if !current_exe_has_virtualization_entitlement() {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "ampul".to_string());
            return Err(Error::Hypervisor(format!(
                "binary '{exe}' lacks com.apple.security.virtualization entitlement (run codesign --force --sign - --entitlements entitlements.plist {exe})"
            )));
        }

        let built = build_vz_config(cfg, None, true)?;
        let (ready_tx, ready_rx) = mpsc::channel::<String>();
        let console_r = unsafe { File::from_raw_fd(built.ser_out_read) };
        unsafe { libc::close(built.ser_in_write) };
        let (wake_r, wake_w) = create_wakeup_pipe()?;
        let console_stop = Arc::new(AtomicBool::new(false));
        let console_stop_t = Arc::clone(&console_stop);
        let console_thread = std::thread::Builder::new()
            .name("ampul-vz-console".into())
            .spawn(move || {
                drain_console_pipe(console_r, wake_r, console_stop_t, Some(ready_tx));
            })?;

        let t0 = Instant::now();
        let (start_tx, start_rx) = mpsc::channel();
        dispatch_sync_closure(built.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(start_tx)),
            };
            msg1_void(
                built.vm,
                "startWithCompletionHandler:",
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        start_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| Error::Timeout(15_000))??;

        let _ready_line = ready_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| Error::Hypervisor("guest AMPUL_INIT_READY timeout".into()))?;
        let boot_ready_ms = t0.elapsed().as_millis() as u64;

        let (vsock_conn, mux) = connect_vsock_mux_retry(built.vm, built.queue, VSOCK_RPC_PORT)?;

        let session = Self {
            vm: built.vm,
            queue: built.queue,
            machine_id_bytes: built.machine_id_bytes,
            mac_address: built.mac_address,
            vcpus: cfg.vcpus,
            ram_mib: cfg.ram_mib,
            kernel_path: cfg.kernel_path.clone(),
            initramfs_path: cfg.initramfs_path.clone(),
            disk_path: cfg.disk_path.clone(),
            vsock_conn: Some(vsock_conn),
            mux: Some(Arc::new(mux)),
            console_stop,
            console_wake_write: Some(wake_w),
            console_thread: Some(console_thread),
            net_proxy: built.net_proxy,
            boot_ready_ms,
            save_restore_supported: built.save_restore_supported,
            stopped: false,
        };
        // Sync guest wall-clock immediately after boot so file mtimes match host UTC time.
        let _ = session.mux()?.sync_time_now();
        // Under NetworkMode::Proxy, mount the sandbox's ephemeral TLS MITM CA cert into the guest.
        if cfg
            .net_proxy
            .as_ref()
            .is_some_and(|p| p.mode == NetworkMode::Proxy)
        {
            if let Some(ca_pem) = session.proxy_ca_cert_pem() {
                session.mux()?.write_file(
                    GUEST_PROXY_CA_PATH,
                    0o644,
                    0,
                    0,
                    ca_pem.as_bytes(),
                    None,
                )?;
            }
        }
        Ok(session)
    }

    /// Restore a live VM from a `.vzsave` memory snapshot onto an independent APFS CoW ext4 disk,
    /// then apply the clone-safety quartet (clock sync, entropy reseed, fresh netproxy, fresh vsock).
    pub fn restore_from_snapshot(
        cfg: &SandboxStartConfig,
        snap: &LiveSnapshotState,
    ) -> Result<(Self, u64)> {
        let (sess, timing) = Self::restore_from_snapshot_timed(cfg, snap)?;
        Ok((sess, timing.total_ms))
    }

    /// Detailed timed variant of `restore_from_snapshot` returning phase-by-phase millisecond telemetry.
    pub fn restore_from_snapshot_timed(
        cfg: &SandboxStartConfig,
        snap: &LiveSnapshotState,
    ) -> Result<(Self, RestoreTiming)> {
        let _pool = AutoreleasePool::new();
        load_vz_framework()?;
        if !current_exe_has_virtualization_entitlement() {
            let exe = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "ampul".to_string());
            return Err(Error::Hypervisor(format!(
                "binary '{exe}' lacks com.apple.security.virtualization entitlement"
            )));
        }

        let t_cfg = Instant::now();
        let built = build_vz_config(cfg, Some((&snap.machine_id_bytes, &snap.mac_address)), false)?;
        let console_r = unsafe { File::from_raw_fd(built.ser_out_read) };
        unsafe { libc::close(built.ser_in_write) };
        let (wake_r, wake_w) = create_wakeup_pipe()?;
        let console_stop = Arc::new(AtomicBool::new(false));
        let console_stop_t = Arc::clone(&console_stop);
        let console_thread = std::thread::Builder::new()
            .name("ampul-vz-console-restored".into())
            .spawn(move || {
                drain_console_pipe(console_r, wake_r, console_stop_t, None);
            })?;
        let config_ms = t_cfg.elapsed().as_millis() as u64;

        let t0 = Instant::now();
        let (rs_tx, rs_rx) = mpsc::channel();
        let save_url = unsafe { nsurl_file(&snap.mem_state_path)? };
        dispatch_sync_closure(built.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(rs_tx)),
            };
            let rest_fn: unsafe extern "C" fn(Id, Sel, Id, Id) =
                std::mem::transmute(objc_msgSend as *const c_void);
            rest_fn(
                built.vm,
                sel("restoreMachineStateFromURL:completionHandler:"),
                save_url,
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        rs_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| Error::Timeout(15_000))??;
        let restore_state_ms = t0.elapsed().as_millis() as u64;

        let t_resume = Instant::now();
        let (rm_tx, rm_rx) = mpsc::channel();
        dispatch_sync_closure(built.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(rm_tx)),
            };
            msg1_void(
                built.vm,
                "resumeWithCompletionHandler:",
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        rm_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| Error::Timeout(15_000))??;
        let resume_ms = t_resume.elapsed().as_millis() as u64;

        let t_vsock = Instant::now();
        let (vsock_conn, mux) = connect_vsock_mux_retry(built.vm, built.queue, VSOCK_RPC_PORT)?;
        let mux = Arc::new(mux);
        let vsock_ms = t_vsock.elapsed().as_millis() as u64;

        // Pipelined Clone-Safety Quartet on every restored/forked live VM:
        // 1. Sync wall-clock to host UTC (prevents stale JWT/TLS dates).
        // 2. Reseed guest kernel CSPRNG from host getentropy (prevents identical UUIDs/TLS nonces).
        // 3. Refresh ephemeral proxy CA cert if fresh netproxy is in Proxy mode.
        let t_q = Instant::now();
        let ca_pair = if cfg
            .net_proxy
            .as_ref()
            .is_some_and(|p| p.mode == NetworkMode::Proxy)
        {
            built
                .net_proxy
                .as_ref()
                .and_then(ZeroExposureProxy::ca_cert_pem)
                .map(|pem| (GUEST_PROXY_CA_PATH, pem))
        } else {
            None
        };
        mux.apply_clone_safety_quartet(ca_pair)?;
        let quartet_ms = t_q.elapsed().as_millis() as u64;

        let total_ms = t0.elapsed().as_millis() as u64;
        let timing = RestoreTiming {
            config_ms,
            restore_state_ms,
            resume_ms,
            vsock_ms,
            quartet_ms,
            total_ms,
        };
        Ok((
            Self {
                vm: built.vm,
                queue: built.queue,
                machine_id_bytes: built.machine_id_bytes,
                mac_address: built.mac_address,
                vcpus: cfg.vcpus,
                ram_mib: cfg.ram_mib,
                kernel_path: cfg.kernel_path.clone(),
                initramfs_path: cfg.initramfs_path.clone(),
                disk_path: cfg.disk_path.clone(),
                vsock_conn: Some(vsock_conn),
                mux: Some(mux),
                console_stop,
                console_wake_write: Some(wake_w),
                console_thread: Some(console_thread),
                net_proxy: built.net_proxy,
                boot_ready_ms: total_ms,
                save_restore_supported: true,
                stopped: false,
            },
            timing,
        ))
    }

    pub fn boot_ready_ms(&self) -> u64 {
        self.boot_ready_ms
    }

    pub fn save_restore_supported(&self) -> bool {
        self.save_restore_supported
    }

    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }

    pub fn kernel_path(&self) -> &Path {
        &self.kernel_path
    }

    pub fn initramfs_path(&self) -> &Path {
        &self.initramfs_path
    }

    pub fn mux(&self) -> Result<Arc<VsockMuxClient>> {
        self.mux.clone().ok_or(Error::SessionClosed)
    }

    /// Open a secondary `AF_VSOCK` multiplexed channel to an arbitrary guest vsock port.
    pub fn connect_vsock_channel(&self, port: u32) -> Result<VzVsockChannel> {
        if self.stopped {
            return Err(Error::SessionClosed);
        }
        let (vsock_conn, mux) = connect_vsock_mux(self.vm, self.queue, port)?;
        Ok(VzVsockChannel {
            mux: Some(mux),
            vsock_conn: Some(vsock_conn),
        })
    }

    pub fn exec(&self, req: &ExecRequest, on_chunk: Option<ChunkCallback>) -> Result<ExecOutcome> {
        let never_cancel = AtomicBool::new(false);
        self.exec_cancellable(req, on_chunk, &never_cancel)
    }

    pub fn exec_cancellable(
        &self,
        req: &ExecRequest,
        on_chunk: Option<ChunkCallback>,
        cancel: &AtomicBool,
    ) -> Result<ExecOutcome> {
        let has_secrets = self
            .net_proxy
            .as_ref()
            .is_some_and(|p| !p.host_secrets().is_empty());
        if !has_secrets {
            return self.mux()?.exec_cancellable(req, on_chunk, cancel);
        }
        let secrets = self.net_proxy.as_ref().unwrap().host_secrets().clone();
        let stdout_scrubber = Arc::new(Mutex::new(StreamingScrubber::new(&secrets)));
        let stderr_scrubber = Arc::new(Mutex::new(StreamingScrubber::new(&secrets)));
        let flush_cb = on_chunk.clone();
        let wrapped_cb: Option<ChunkCallback> = on_chunk.map(|cb| {
            let so = Arc::clone(&stdout_scrubber);
            let se = Arc::clone(&stderr_scrubber);
            let f: ChunkCallback = Arc::new(move |kind: StreamKind, data: &[u8]| {
                let cleaned = match kind {
                    StreamKind::Stdout => so.lock().unwrap().push(data),
                    StreamKind::Stderr => se.lock().unwrap().push(data),
                };
                if !cleaned.is_empty() {
                    cb(kind, &cleaned);
                }
            });
            f
        });
        let mut outcome = self.mux()?.exec_cancellable(req, wrapped_cb, cancel)?;
        // Flush any trailing bytes held in StreamingScrubber's overlap tail window.
        if let Some(cb) = flush_cb {
            let out_tail = stdout_scrubber.lock().unwrap().finish();
            if !out_tail.is_empty() {
                cb(StreamKind::Stdout, &out_tail);
            }
            let err_tail = stderr_scrubber.lock().unwrap().finish();
            if !err_tail.is_empty() {
                cb(StreamKind::Stderr, &err_tail);
            }
        }
        if let Some(proxy) = self.net_proxy.as_ref() {
            let (out_clean, n_out) = proxy.scrub_bytes_counted(&outcome.stdout);
            let (err_clean, n_err) = proxy.scrub_bytes_counted(&outcome.stderr);
            outcome.stdout = out_clean;
            outcome.stderr = err_clean;
            proxy.record_redactions(n_out + n_err);
        }
        Ok(outcome)
    }

    pub fn proxy_ca_cert_pem(&self) -> Option<&str> {
        self.net_proxy
            .as_ref()
            .and_then(ZeroExposureProxy::ca_cert_pem)
    }

    pub fn audit_snapshot(&self) -> NetworkAuditSummary {
        self.net_proxy
            .as_ref()
            .map(ZeroExposureProxy::audit_snapshot)
            .unwrap_or_default()
    }

    /// Save a live `.vzsave` RAM snapshot + APFS `clonefile()` CoW ext4 disk snapshot.
    /// Quiesces guest filesystem and closes active vsock BEFORE pause so restored forks can
    /// immediately accept fresh host connections without rebooting.
    pub fn save_live_snapshot(
        &mut self,
        mem_state_path: &Path,
        disk_snapshot_path: &Path,
    ) -> Result<(LiveSnapshotState, u64)> {
        let _pool = AutoreleasePool::new();
        if let Some(parent) = mem_state_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(mem_state_path);

        // 1. Flush guest ext4 filesystem cleanly before pausing.
        self.mux()?.prepare_snapshot()?;

        // 2. Close active vsock connection so guest ampul-init returns to accept4() BEFORE pause.
        self.mux.take();
        if let Some(c) = self.vsock_conn.take() {
            unsafe { objc_release(c) };
        }
        std::thread::sleep(Duration::from_millis(15));

        // 3. Pause VM.
        let (p_tx, p_rx) = mpsc::channel();
        dispatch_sync_closure(self.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(p_tx)),
            };
            msg1_void(
                self.vm,
                "pauseWithCompletionHandler:",
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        p_rx.recv_timeout(Duration::from_secs(10))
            .map_err(|_| Error::Timeout(10_000))??;

        // 4. While VM is paused (disk completely quiescent!), APFS clonefile() the ext4 disk
        //    and save full guest RAM state to `.vzsave`.
        let t0 = Instant::now();
        let disk_clone_res = ampul_core::cow::cow_clone_file(&self.disk_path, disk_snapshot_path);

        let (s_tx, s_rx) = mpsc::channel();
        let save_url = unsafe { nsurl_file(mem_state_path)? };
        dispatch_sync_closure(self.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(s_tx)),
            };
            let save_fn: unsafe extern "C" fn(Id, Sel, Id, Id) =
                std::mem::transmute(objc_msgSend as *const c_void);
            save_fn(
                self.vm,
                sel("saveMachineStateToURL:completionHandler:"),
                save_url,
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        let save_res = s_rx
            .recv_timeout(Duration::from_secs(20))
            .map_err(|_| Error::Timeout(20_000))?;
        let save_ms = t0.elapsed().as_millis() as u64;

        // 5. Resume original VM and reconnect vsock so original session stays live uninterrupted!
        let (r_tx, r_rx) = mpsc::channel();
        dispatch_sync_closure(self.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(r_tx)),
            };
            msg1_void(
                self.vm,
                "resumeWithCompletionHandler:",
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        let _ = r_rx.recv_timeout(Duration::from_secs(10));

        if let Ok((vc, mux)) = connect_vsock_mux(self.vm, self.queue, VSOCK_RPC_PORT) {
            self.vsock_conn = Some(vc);
            self.mux = Some(Arc::new(mux));
        }

        disk_clone_res?;
        save_res?;
        let mem_bytes = std::fs::metadata(mem_state_path)
            .map(|m| m.len())
            .unwrap_or(0);

        Ok((
            LiveSnapshotState {
                mem_state_path: mem_state_path.to_path_buf(),
                disk_path: disk_snapshot_path.to_path_buf(),
                machine_id_bytes: self.machine_id_bytes.clone(),
                mac_address: self.mac_address.clone(),
                vcpus: self.vcpus,
                ram_mib: self.ram_mib,
                mem_bytes,
            },
            save_ms,
        ))
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if let Some(m) = self.mux.take() {
            let _ = m.shutdown();
        }
        if let Some(c) = self.vsock_conn.take() {
            unsafe { objc_release(c) };
        }
        let (st_tx, st_rx) = mpsc::channel();
        dispatch_sync_closure(self.queue, || unsafe {
            let blk = ErrBlock {
                isa: &_NSConcreteStackBlock,
                flags: 0,
                reserved: 0,
                invoke: err_block_invoke,
                descriptor: &ERR_BLOCK_DESC,
                tx: Box::into_raw(Box::new(st_tx)),
            };
            msg1_void(
                self.vm,
                "stopWithCompletionHandler:",
                (&blk as *const ErrBlock).cast_mut().cast(),
            );
        });
        let _ = st_rx.recv_timeout(Duration::from_secs(3));
        self.net_proxy.take();
        self.console_stop.store(true, Ordering::SeqCst);
        if let Some(wake_w) = self.console_wake_write.take() {
            let b = [1u8; 1];
            unsafe {
                let _ = libc::write(wake_w, b.as_ptr().cast(), 1);
                libc::close(wake_w);
            }
        }
        unsafe {
            objc_release(self.vm);
            dispatch_release(self.queue);
        }
        if let Some(h) = self.console_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for VzVmSession {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// RAII handle for a secondary `AF_VSOCK` channel attached to a live `VzVmSession`.
pub struct VzVsockChannel {
    mux: Option<VsockMuxClient>,
    vsock_conn: Option<Id>,
}

unsafe impl Send for VzVsockChannel {}

impl VzVsockChannel {
    pub fn mux(&self) -> &VsockMuxClient {
        self.mux.as_ref().expect("vsock channel active")
    }
}

impl Drop for VzVsockChannel {
    fn drop(&mut self) {
        self.mux.take();
        if let Some(c) = self.vsock_conn.take() {
            unsafe { objc_release(c) };
        }
    }
}

struct BuiltVzVm {
    vm: Id,
    queue: *mut c_void,
    machine_id_bytes: Vec<u8>,
    mac_address: String,
    ser_in_write: c_int,
    ser_out_read: c_int,
    net_proxy: Option<ZeroExposureProxy>,
    save_restore_supported: bool,
}

fn build_vz_config(
    cfg: &SandboxStartConfig,
    restore_identity: Option<(&[u8], &str)>,
    check_save_restore: bool,
) -> Result<BuiltVzVm> {
    let mut ser_in = [0 as c_int; 2];
    let mut ser_out = [0 as c_int; 2];
    if unsafe { libc::pipe(ser_in.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(ser_out.as_mut_ptr()) } != 0
    {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }

    let mac_address = restore_identity
        .map(|(_, mac)| mac.to_string())
        .unwrap_or_else(|| "02:aa:bb:cc:dd:15".to_string());

    // Always attach a point-to-point SOCK_DGRAM virtio-net device backed by host-side
    // fail-closed ZeroExposureProxy so live snapshots & network isolation are 100% consistent.
    let (net_cfg, net_proxy) = {
        let mut fds = [0 as c_int; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        let sz: c_int = 1024 * 1024;
        for fd in fds {
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&sz as *const c_int).cast(),
                    4,
                );
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&sz as *const c_int).cast(),
                    4,
                );
            }
        }
        let proxy_cfg = cfg.net_proxy.clone().unwrap_or_default();
        let proxy = ZeroExposureProxy::start(fds[1], proxy_cfg)?;
        let ndev = unsafe {
            let net_fh = nsfilehandle(fds[0], true)?;
            let att = msg1(
                msg0(cls("VZFileHandleNetworkDeviceAttachment")?, "alloc"),
                "initWithFileHandle:",
                net_fh,
            );
            let ndev = msg0(
                msg0(cls("VZVirtioNetworkDeviceConfiguration")?, "alloc"),
                "init",
            );
            msg1_void(ndev, "setAttachment:", att);
            let mac_obj = msg1(
                msg0(cls("VZMACAddress")?, "alloc"),
                "initWithString:",
                nsstring(&mac_address)?,
            );
            if !mac_obj.is_null() {
                msg1_void(ndev, "setMACAddress:", mac_obj);
                objc_release(mac_obj);
            }
            objc_release(att);
            objc_release(net_fh);
            ndev
        };
        (ndev, Some(proxy))
    };

    unsafe {
        let boot = msg1(
            msg0(cls("VZLinuxBootLoader")?, "alloc"),
            "initWithKernelURL:",
            nsurl_file(&cfg.kernel_path)?,
        );
        msg1_void(
            boot,
            "setInitialRamdiskURL:",
            nsurl_file(&cfg.initramfs_path)?,
        );
        let cmdline = std::env::var("AMPUL_KERNEL_CMDLINE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if std::env::var("AMPUL_VERBOSE_CONSOLE").is_ok_and(|v| v == "1" || v == "true") {
                    "console=hvc0 rdinit=/init loglevel=6".to_string()
                } else {
                    "console=hvc0 rdinit=/init quiet loglevel=0".to_string()
                }
            });
        msg1_void(boot, "setCommandLine:", nsstring(&cmdline)?);

        let platform = msg0(
            msg0(cls("VZGenericPlatformConfiguration")?, "alloc"),
            "init",
        );
        let machine_id_bytes = if let Some((mid_bytes, _)) = restore_identity {
            let nsdata = vec_to_nsdata(mid_bytes)?;
            let mid = msg1(
                msg0(cls("VZGenericMachineIdentifier")?, "alloc"),
                "initWithDataRepresentation:",
                nsdata,
            );
            if mid.is_null() {
                return Err(Error::Hypervisor(
                    "failed to restore VZGenericMachineIdentifier from bytes".into(),
                ));
            }
            msg1_void(platform, "setMachineIdentifier:", mid);
            objc_release(mid);
            mid_bytes.to_vec()
        } else {
            let mid = msg0(platform, "machineIdentifier");
            let data = msg0(mid, "dataRepresentation");
            nsdata_to_vec(data)
        };

        let mut err: Id = std::ptr::null_mut();
        let disk_alloc = msg0(cls("VZDiskImageStorageDeviceAttachment")?, "alloc");
        let sync_sel = sel("initWithURL:readOnly:cachingMode:synchronizationMode:error:");
        let resp_fn: unsafe extern "C" fn(Id, Sel, Sel) -> bool =
            std::mem::transmute(objc_msgSend as *const c_void);
        let disk_att = if resp_fn(disk_alloc, sel("respondsToSelector:"), sync_sel) {
            // macOS 12+: VZDiskImageCachingModeCached = 2, VZDiskImageSynchronizationModeNone = 2
            // Avoids serialized F_FULLFSYNC NVMe stalls across concurrent sandboxes while keeping
            // full host page-cache visibility on macOS APFS.
            let disk_init_fast: unsafe extern "C" fn(
                Id,
                Sel,
                Id,
                bool,
                isize,
                isize,
                *mut Id,
            ) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
            disk_init_fast(
                disk_alloc,
                sync_sel,
                nsurl_file(&cfg.disk_path)?,
                false,
                2,
                2,
                &mut err,
            )
        } else {
            let disk_init: unsafe extern "C" fn(Id, Sel, Id, bool, *mut Id) -> Id =
                std::mem::transmute(objc_msgSend as *const c_void);
            disk_init(
                disk_alloc,
                sel("initWithURL:readOnly:error:"),
                nsurl_file(&cfg.disk_path)?,
                false,
                &mut err,
            )
        };
        if disk_att.is_null() {
            return Err(Error::Hypervisor(format!(
                "disk attachment failed: {}",
                describe_nserror(err)
            )));
        }
        let blk = msg1(
            msg0(cls("VZVirtioBlockDeviceConfiguration")?, "alloc"),
            "initWithAttachment:",
            disk_att,
        );
        let vsock_cfg = msg0(
            msg0(cls("VZVirtioSocketDeviceConfiguration")?, "alloc"),
            "init",
        );
        let entropy = msg0(
            msg0(cls("VZVirtioEntropyDeviceConfiguration")?, "alloc"),
            "init",
        );

        let ser_r_fh = nsfilehandle(ser_in[0], true)?;
        let ser_w_fh = nsfilehandle(ser_out[1], true)?;
        let ser_att = msg2(
            msg0(cls("VZFileHandleSerialPortAttachment")?, "alloc"),
            "initWithFileHandleForReading:fileHandleForWriting:",
            ser_r_fh,
            ser_w_fh,
        );
        objc_release(ser_r_fh);
        objc_release(ser_w_fh);
        let ser_cfg = msg0(
            msg0(
                cls("VZVirtioConsoleDeviceSerialPortConfiguration")?,
                "alloc",
            ),
            "init",
        );
        msg1_void(ser_cfg, "setAttachment:", ser_att);

        let vz_cfg = msg0(msg0(cls("VZVirtualMachineConfiguration")?, "alloc"), "init");
        msg1_void(vz_cfg, "setBootLoader:", boot);
        msg1_usize_void(vz_cfg, "setCPUCount:", usize::from(cfg.vcpus));
        msg1_u64_void(
            vz_cfg,
            "setMemorySize:",
            u64::from(cfg.ram_mib) * 1024 * 1024,
        );
        msg1_void(vz_cfg, "setPlatform:", platform);
        msg1_void(vz_cfg, "setStorageDevices:", nsarray_one(blk)?);
        msg1_void(vz_cfg, "setSocketDevices:", nsarray_one(vsock_cfg)?);
        msg1_void(vz_cfg, "setSerialPorts:", nsarray_one(ser_cfg)?);
        msg1_void(vz_cfg, "setEntropyDevices:", nsarray_one(entropy)?);
        msg1_void(vz_cfg, "setNetworkDevices:", nsarray_one(net_cfg)?);

        let val_fn: unsafe extern "C" fn(Id, Sel, *mut Id) -> bool =
            std::mem::transmute(objc_msgSend as *const c_void);
        if !val_fn(vz_cfg, sel("validateWithError:"), &mut err) {
            return Err(Error::Hypervisor(format!(
                "VZ config invalid: {}",
                describe_nserror(err)
            )));
        }

        let save_restore_supported = if check_save_restore {
            let mut save_err: Id = std::ptr::null_mut();
            val_fn(
                vz_cfg,
                sel("validateSaveRestoreSupportWithError:"),
                &mut save_err,
            )
        } else {
            true
        };

        let q_label = CString::new("ampul.vz.queue").expect("queue label");
        let queue = dispatch_queue_create(q_label.as_ptr(), std::ptr::null());
        let init_vm: unsafe extern "C" fn(Id, Sel, Id, *mut c_void) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        let vm = init_vm(
            msg0(cls("VZVirtualMachine")?, "alloc"),
            sel("initWithConfiguration:queue:"),
            vz_cfg,
            queue,
        );
        objc_release(vz_cfg);
        objc_release(boot);
        objc_release(platform);
        objc_release(disk_att);
        objc_release(blk);
        objc_release(vsock_cfg);
        objc_release(entropy);
        objc_release(ser_att);
        objc_release(ser_cfg);
        objc_release(net_cfg);
        if vm.is_null() {
            dispatch_release(queue);
            return Err(Error::Hypervisor(
                "VZVirtualMachine init returned nil".into(),
            ));
        }

        Ok(BuiltVzVm {
            vm,
            queue,
            machine_id_bytes,
            mac_address,
            ser_in_write: ser_in[1],
            ser_out_read: ser_out[0],
            net_proxy,
            save_restore_supported,
        })
    }
}

fn create_wakeup_pipe() -> Result<(File, c_int)> {
    let mut fds = [0 as c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok((unsafe { File::from_raw_fd(fds[0]) }, fds[1]))
}

/// Drain guest serial console pipe using `poll(2)` + a wakeup self-pipe so shutdown wakes
/// in ~0 ms even if macOS defers releasing its internal serial-port `NSFileHandle` write end.
fn drain_console_pipe(
    mut console_r: File,
    _wake_r: File,
    stop: Arc<AtomicBool>,
    mut ready_tx: Option<mpsc::Sender<String>>,
) {
    let fd = console_r.as_raw_fd();
    let wake_fd = _wake_r.as_raw_fd();
    let mut line_buf = String::new();
    let mut chunk = [0u8; 1024];
    while !stop.load(Ordering::Relaxed) {
        let mut pfds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let pr = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 50) };
        if pr == 0 {
            continue;
        }
        if pr < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            break;
        }
        if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            match console_r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ready_tx.is_some() {
                        line_buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                        while let Some(pos) = line_buf.find('\n') {
                            let line: String = line_buf.drain(..=pos).collect();
                            if line.contains("AMPUL_INIT_READY") {
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(line.trim().to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn connect_vsock_mux_retry(
    vm: Id,
    queue: *mut c_void,
    port: u32,
) -> Result<(Id, VsockMuxClient)> {
    let mut last_err = None;
    for attempt in 0..25u32 {
        match connect_vsock_mux(vm, queue, port) {
            Ok(pair) => return Ok(pair),
            Err(e) => {
                last_err = Some(e);
                if attempt < 24 {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| Error::Hypervisor("vsock connect failed".into())))
}

fn connect_vsock_mux(vm: Id, queue: *mut c_void, port: u32) -> Result<(Id, VsockMuxClient)> {
    let (conn_tx, conn_rx) = mpsc::channel();
    dispatch_sync_closure(queue, || unsafe {
        let sdevs = msg0(vm, "socketDevices");
        let obj_at: unsafe extern "C" fn(Id, Sel, usize) -> Id =
            std::mem::transmute(objc_msgSend as *const c_void);
        let sdev = obj_at(sdevs, sel("objectAtIndex:"), 0);
        let blk = ConnBlock {
            isa: &_NSConcreteStackBlock,
            flags: 0,
            reserved: 0,
            invoke: conn_block_invoke,
            descriptor: &CONN_BLOCK_DESC,
            tx: Box::into_raw(Box::new(conn_tx)),
        };
        let conn_fn: unsafe extern "C" fn(Id, Sel, u32, Id) =
            std::mem::transmute(objc_msgSend as *const c_void);
        conn_fn(
            sdev,
            sel("connectToPort:completionHandler:"),
            port,
            (&blk as *const ConnBlock).cast_mut().cast(),
        );
    });
    let (vsock_conn, raw_fd) = conn_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| Error::Timeout(10_000))??;
    let dup_fd = unsafe { libc::dup(raw_fd) };
    if dup_fd < 0 {
        unsafe { objc_release(vsock_conn) };
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    let stream = unsafe { File::from_raw_fd(dup_fd) };
    let mux = VsockMuxClient::new(stream)?;
    Ok((vsock_conn, mux))
}
