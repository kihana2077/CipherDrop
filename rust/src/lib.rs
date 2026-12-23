pub mod device;
pub use pair::Prompt;
mod pair;
mod stream;
use anyhow::{Context, Result, ensure};
use std::{
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Control {
    stopped: AtomicBool,
    pub resumable: bool,
    paused: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
    pub listening: AtomicBool,
}
impl Control {
    pub fn with_resume(enabled: bool) -> Self {
        Self {
            resumable: enabled,
            ..Self::default()
        }
    }
    pub fn pause(&self, value: bool) {
        self.paused.store(value, Ordering::Relaxed)
    }
    pub fn cancel(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(s) = self.socket.lock().unwrap().as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
    fn check(&self) -> Result<()> {
        ensure!(!self.stopped.load(Ordering::Relaxed), "已取消");
        Ok(())
    }
    fn track(&self, s: TcpStream, secs: u64) -> Result<TcpStream> {
        let t = Some(Duration::from_secs(secs));
        s.set_read_timeout(t)?;
        s.set_write_timeout(t)?;
        *self.socket.lock().unwrap() = Some(s.try_clone()?);
        self.check()?;
        Ok(s)
    }
    fn accept(
        &self,
        l: &TcpListener,
        expected: Option<Ipv4Addr>,
        timeout: u64,
    ) -> Result<Option<TcpStream>> {
        l.set_nonblocking(true)?;
        let start = Instant::now();
        loop {
            self.check()?;
            if start.elapsed().as_secs() >= timeout {
                return Ok(None);
            }
            match l.accept() {
                Ok((s, addr)) => {
                    if addr.ip().is_loopback()
                        || matches!(addr.ip(),std::net::IpAddr::V4(ip) if ip.is_private())
                    {
                        if expected.is_none_or(|ip| ip == addr.ip()) {
                            s.set_nonblocking(false)?;
                            return Ok(Some(s));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(80))
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}
pub const MAX_FILES: usize = 100;
pub const COMPAT_BYTES: usize = 1024 * 1024 * 1024;
pub const MAX_FILE: usize = 16 * COMPAT_BYTES;
pub const MAX_BYTES: usize = 64 * COMPAT_BYTES;

fn add_size(total: u64, n: u64) -> Result<u64> {
    ensure!(n <= MAX_FILE as u64, "单文件超过 16 GiB");
    ensure!(total <= MAX_BYTES as u64 - n, "总大小不能超过 64 GiB");
    Ok(total + n)
}
pub fn validate(paths: &[PathBuf]) -> Result<u64> {
    ensure!(
        !paths.is_empty() && paths.len() <= MAX_FILES,
        "请选 1 至 100 个文件"
    );
    let mut sum = 0;
    for p in paths {
        let meta = p
            .metadata()
            .with_context(|| format!("无法读取 {}", p.display()))?;
        ensure!(meta.is_file(), "{} 不是普通文件", p.display());
        sum = add_size(sum, meta.len())?;
    }
    Ok(sum)
}
pub enum Transfer {
    Send(Vec<PathBuf>),
    Receive(PathBuf),
}
pub enum Event {
    Preparing,
    Progress {
        index: usize,
        done: usize,
        size: usize,
    },
    Complete(PathBuf),
}
pub struct Job {
    pub ip: Ipv4Addr,
    pub transfer: Transfer,
    pub chacha: bool,
}
impl Job {
    pub fn run(
        self,
        c: Arc<Control>,
        approve: impl FnOnce(String) -> Result<()>,
        notify: impl FnMut(Event),
    ) -> Result<String> {
        self.run_with_device(
            c,
            None,
            |prompt| {
                approve(prompt.code)?;
                Ok(false)
            },
            notify,
        )
    }
    pub fn run_with_device(
        self,
        c: Arc<Control>,
        mode: Option<device::DeviceMode>,
        approve: impl FnOnce(Prompt) -> Result<bool>,
        mut notify: impl FnMut(Event),
    ) -> Result<String> {
        ensure!(
            self.ip.is_private() || self.ip.is_loopback(),
            "请使用局域网 IPv4 地址"
        );
        let connect =
            |port| TcpStream::connect_timeout(&(self.ip, port).into(), Duration::from_secs(6));
        let (pair_socket, listener) = if let Transfer::Send(paths) = &self.transfer {
            let total = validate(paths)?;
            if !c.resumable {
                ensure!(
                    total <= COMPAT_BYTES as u64
                        && paths
                            .iter()
                            .all(|p| p.metadata().is_ok_and(|m| m.len() <= stream::LIMIT as u64)),
                    "兼容模式限单文件 100 MiB、每批 1 GiB，请在两端开启续传"
                );
            }
            (
                connect(8766).context("连接失败，请确认对方已开启接收")?,
                None,
            )
        } else {
            ensure!(
                matches!(&self.transfer,Transfer::Receive(dir) if dir.is_dir()),
                "请选择保存文件夹"
            );
            let l = TcpListener::bind((self.ip, 8765)).context("传输端口 8765 不可用")?;
            let p = TcpListener::bind((self.ip, 8766)).context("配对端口 8766 不可用")?;
            c.listening.store(true, Ordering::Relaxed);
            let result = c.accept(&p, None, 120);
            c.listening.store(false, Ordering::Relaxed);
            (result?.context("等待连接超时")?, Some(l))
        };
        let peer = match pair_socket.peer_addr()?.ip() {
            std::net::IpAddr::V4(ip) => ip,
            _ => anyhow::bail!("需要 IPv4"),
        };
        let pairing = c.track(pair_socket, 120)?;
        let timeout = pairing.try_clone()?;
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        thread::spawn(move || {
            if matches!(
                rx.recv_timeout(Duration::from_secs(120)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = timeout.shutdown(Shutdown::Both);
            }
        });
        let session = pair::negotiate(pairing, listener.is_none(), mode.as_ref(), approve)
            .context("配对未完成，请检查双方模式和设备身份")?;
        drop(tx);
        c.socket.lock().unwrap().take();
        c.check()?;
        match self.transfer {
            Transfer::Receive(dir) => {
                let l = listener.unwrap();
                let mut batch = stream::Batch::default();
                let mut index = 0;
                loop {
                    let Some(connection) =
                        c.accept(&l, Some(peer), if index == 0 { 120 } else { 15 })?
                    else {
                        ensure!(index > 0, "等待连接超时");
                        return Ok(format!("已接收 {index} 个文件，等待超时，已断开"));
                    };
                    let socket = c.track(connection, 30)?;
                    if c.resumable && index == 0 {
                        notify(Event::Preparing);
                    }
                    let next = stream::receive_with(
                        socket,
                        &session,
                        &dir,
                        &mut batch,
                        &c,
                        |done, size| notify(Event::Progress { index, done, size }),
                    )?;
                    c.socket.lock().unwrap().take();
                    match next {
                        Some(path) => {
                            notify(Event::Complete(path));
                            index += 1;
                        }
                        None => break,
                    }
                }
                Ok(format!("已接收 {index} 个文件 · {}", dir.display()))
            }
            Transfer::Send(paths) => {
                for (index, path) in paths.iter().enumerate() {
                    c.check()?;
                    let socket = c.track(connect(8765)?, 30)?;
                    if c.resumable {
                        notify(Event::Preparing);
                    }
                    let progress = |done, size| notify(Event::Progress { index, done, size });
                    if c.resumable {
                        stream::send_resumable(socket, &session, path, self.chacha, &c, progress)
                    } else {
                        stream::send(socket, &session, path, self.chacha, progress).map(|_| ())
                    }
                    .with_context(|| format!("第 {} 个文件传输失败", index + 1))?;
                    notify(Event::Complete(path.clone()));
                    c.socket.lock().unwrap().take();
                }
                let closed = connect(8765)
                    .ok()
                    .and_then(|s| c.track(s, 3).ok())
                    .is_some_and(|socket| stream::close(socket, &session).is_ok());
                c.socket.lock().unwrap().take();
                Ok(format!(
                    "已发送 {} 个文件{}",
                    paths.len(),
                    if closed {
                        ""
                    } else {
                        "，对方未确认关闭会话"
                    }
                ))
            }
        }
    }
}
pub fn identity() -> Result<[u8; 16]> {
    pair::random()
}
impl Control {
    pub fn cancelled(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_preserves_existing_file_and_rejects_mismatch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let out = root.path().join("out");
        std::fs::create_dir(&out)?;
        let file = root.path().join("中文.txt");
        let data = vec![27; 1048577];
        std::fs::write(&file, &data)?;
        std::fs::write(out.join("中文.txt"), "old")?;
        for allow in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let (tx, rx) = std::sync::mpsc::channel();
            let dir = out.clone();
            let receiver = thread::spawn(move || -> Result<PathBuf> {
                let stream = listener.accept()?.0;
                stream.set_read_timeout(Some(Duration::from_secs(8)))?;
                let session = pair::pair(stream, false, |code| {
                    tx.send(code)?;
                    Ok(())
                })?;
                stream::receive(
                    listener.accept()?.0,
                    &session,
                    &dir,
                    &mut stream::Batch::default(),
                    |_, _| {},
                )?
                .context("未收到文件")
            });
            let socket = TcpStream::connect(addr)?;
            socket.set_read_timeout(Some(Duration::from_secs(8)))?;
            let session = pair::pair(socket, true, |code| {
                ensure!(rx.recv_timeout(Duration::from_secs(8))? == code);
                ensure!(allow, "denied");
                Ok(())
            });
            if allow {
                stream::send(
                    TcpStream::connect(addr)?,
                    &session?,
                    &file,
                    false,
                    |_, _| {},
                )?;
                let saved = receiver.join().unwrap()?;
                assert_eq!(std::fs::read(saved)?, data);
            } else {
                assert!(session.is_err());
                assert!(receiver.join().unwrap().is_err());
                assert_eq!(out.read_dir()?.count(), 1);
            }
            assert_eq!(std::fs::read(out.join("中文.txt"))?, b"old");
        }
        Ok(())
    }

    #[test]
    fn limits_before_pairing() -> Result<()> {
        let tmp = tempfile::NamedTempFile::new()?;
        let p = tmp.path().to_owned();
        assert!(validate(&[]).is_err());
        assert!(validate(&vec![p.clone(); MAX_FILES + 1]).is_err());
        let max = MAX_FILE as u64;
        assert!(add_size(0, max + 1).is_err());
        assert_eq!(add_size(3 * max, max)?, MAX_BYTES as u64);
        assert!(add_size(4 * max, 1).is_err());
        Ok(())
    }

    #[test]
    fn batch_cancel_then_retry_only_pending() -> Result<()> {
        let root = tempfile::tempdir()?;
        let out = root.path().join("received");
        std::fs::create_dir(&out)?;
        let mut pending = vec![];
        for name in ["第一份.txt", "two.bin", "empty"] {
            let path = root.path().join(name);
            std::fs::write(
                &path,
                if name == "empty" {
                    vec![]
                } else {
                    vec![1; 1048579]
                },
            )?;
            pending.push(path);
        }
        let ip = Ipv4Addr::LOCALHOST;
        for interrupt in [true, false] {
            let sender = Arc::new(Control::default());
            let receiver = Arc::new(Control::default());
            let inbound = receiver.clone();
            let job = Job {
                ip,
                transfer: Transfer::Receive(out.clone()),
                chacha: false,
            };
            let (tx, rx) = std::sync::mpsc::channel();
            let t = thread::spawn(move || {
                job.run(
                    inbound,
                    |code| {
                        tx.send(code)?;
                        Ok(())
                    },
                    |_| {},
                )
            });
            let start = Instant::now();
            while !receiver.listening.load(Ordering::Relaxed) {
                ensure!(start.elapsed().as_secs() < 4, "回环端口不可用");
                thread::sleep(Duration::from_millis(20));
            }
            let mut completed = 0;
            let result = Job {
                ip,
                transfer: Transfer::Send(pending.clone()),
                chacha: true,
            }
            .run(
                sender.clone(),
                |code| {
                    ensure!(rx.recv_timeout(Duration::from_secs(6))? == code);
                    Ok(())
                },
                |event| {
                    if let Event::Complete(_) = event {
                        completed += 1;
                        if interrupt {
                            sender.cancel()
                        }
                    }
                },
            );
            if interrupt {
                assert!(result.is_err());
                assert_eq!(completed, 1);
                receiver.cancel();
                assert!(t.join().unwrap().is_err());
            } else {
                assert!(result?.contains("已发送 2 个文件"));
                assert!(t.join().unwrap()?.contains("已接收 2 个文件"));
            }
            for path in pending.drain(..completed) {
                assert_eq!(
                    std::fs::read(&path)?,
                    std::fs::read(out.join(path.file_name().unwrap()))?
                );
            }
        }
        assert!(pending.is_empty());
        assert_eq!(out.read_dir()?.count(), 3);
        Ok(())
    }
}
#[cfg(all(test, windows))]
mod device_tests;
