//! CDR6 uses a fresh signed envelope per attempt. Only verified plaintext
//! chunks survive a disconnect. No transport key or nonce is persisted.
use super::*;
use crate::{Control, MAX_BYTES, MAX_FILE, MAX_FILES};
use hmac::{Hmac, Mac};
use openssl::sha::Sha256;
use std::{
    io::{Seek, SeekFrom},
    sync::atomic::Ordering,
    time::Duration,
};

const CHUNK: usize = 1024 * 1024;
const WAIT: Duration = Duration::from_secs(600);

struct Channel([u8; 32]);
impl Channel {
    fn new(m: &[u8; 56], raw: &[u8]) -> Self {
        let mut key = [0; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(raw), m)
            .expand(b"cipherdrop/v6/control", &mut key)
            .unwrap();
        Self(key)
    }
    fn mac(&self, label: &str, n: usize, digest: &[u8]) -> Hmac<sha2::Sha256> {
        let mut mac = Hmac::new_from_slice(&self.0).unwrap();
        mac.update(label.as_bytes());
        mac.update(&(n as u64).to_be_bytes());
        mac.update(digest);
        mac
    }
    fn put(&self, w: &mut TcpStream, label: &str, n: usize, digest: &[u8]) -> Result<()> {
        let mut msg = [0; 40];
        msg[..8].copy_from_slice(&(n as u64).to_be_bytes());
        msg[8..].copy_from_slice(&self.mac(label, n, digest).finalize().into_bytes());
        w.write_all(&msg)?;
        Ok(())
    }
    fn get(&self, r: &mut TcpStream, label: &str, digest: &[u8]) -> Result<usize> {
        let mut msg = [0; 40];
        r.read_exact(&mut msg)?;
        let n = usize::try_from(u64::from_be_bytes(msg[..8].try_into()?))?;
        ensure!(
            self.mac(label, n, digest).verify_slice(&msg[8..]).is_ok(),
            "续传确认无效"
        );
        Ok(n)
    }
}
fn hash_prefix(f: &mut File, n: usize, c: &Control) -> Result<Sha256> {
    f.rewind()?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; CHUNK.min(n)];
    for _ in 0..n / CHUNK {
        c.check()?;
        f.read_exact(&mut buf)?;
        hash.update(&buf);
    }
    Ok(hash)
}
fn token(file: &mut File, name: &str, size: usize) -> Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(name.as_bytes());
    hash.update(&(size as u64).to_be_bytes());
    let mut sample = vec![0; size.min(65536)];
    file.read_exact(&mut sample)?;
    hash.update(&sample);
    file.seek(SeekFrom::End(-(sample.len() as i64)))?;
    file.read_exact(&mut sample)?;
    hash.update(&sample);
    Ok(hash.finish())
}
fn source(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1);
    }
    Ok(options.open(path)?)
}
pub(crate) fn send(
    mut socket: TcpStream,
    s: &Session,
    path: &Path,
    chacha: bool,
    c: &Control,
    mut progress: impl FnMut(usize, usize),
) -> Result<()> {
    let mut file = source(path)?;
    let meta = file.metadata()?;
    let size = usize::try_from(meta.len())?;
    ensure!(size <= MAX_FILE, "单文件不得超过 16 GiB");
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("文件名无效")?;
    ensure!(valid(name), "文件名无效");
    let mut info = token(&mut file, name, size)?.to_vec();
    info.extend_from_slice(name.as_bytes());
    let (h, m) = prepare(s, size, chacha, 6, &info)?;
    let raw = serde_json::to_vec(&h)?;
    let ch = Channel::new(&m, &raw);
    socket.set_nodelay(true)?;
    socket.write_all(b"CDR6")?;
    frame(&mut socket, &raw)?;
    frame(&mut socket, &sign(&s.own, &raw)?)?;
    let offered = ch
        .get(&mut socket, "offset", &[])
        .context("请确认接收端为 v0.5 或更新版且已开启续传")?;
    ensure!(offered <= size && offered % CHUNK == 0);
    socket.set_read_timeout(Some(WAIT))?;
    let mut hash = hash_prefix(&mut file, offered, c)?;
    let prefix = hash.clone().finish();
    let proof = ch.mac("prefix", offered, &prefix).finalize().into_bytes();
    socket.write_all(&proof)?;
    ch.put(&mut socket, "proposal", offered, &proof)?;
    let offset = ch.get(&mut socket, "accepted", &[])?;
    ensure!(offset == 0 || offset == offered);
    if offset == 0 {
        file.rewind()?;
        hash = Sha256::new()
    }
    socket.set_read_timeout(Some(Duration::from_secs(60)))?;
    progress(offset, size);
    let mut buf = vec![0; CHUNK.min(size)];
    let mut heartbeat = 0;
    for i in offset / CHUNK..h.count() {
        while c.paused.load(Ordering::Relaxed) {
            c.check()?;
            socket.write_all(&[0; 4])?;
            ch.put(&mut socket, "pause", heartbeat, &[])?;
            heartbeat += 1;
            for _ in 0..20 {
                if !c.paused.load(Ordering::Relaxed) {
                    break;
                }
                c.check()?;
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        c.check()?;
        buf.truncate(CHUNK.min(size - i * CHUNK));
        file.read_exact(&mut buf)?;
        hash.update(&buf);
        frame(&mut socket, &h.crypt(&m, Some(i), &buf, true)?)?;
        progress(i * CHUNK + buf.len(), size);
    }
    c.check()?;
    let after = file.metadata()?;
    ensure!(
        meta.len() == after.len() && meta.modified().ok() == after.modified().ok(),
        "发送期间源文件发生变化"
    );
    let digest = hash.finish();
    ch.put(&mut socket, "complete", size, &digest)?;
    ensure!(
        ch.get(&mut socket, "saved", &digest)? == size,
        "接收回执无效"
    );
    Ok(())
}

fn open_part(path: &Path) -> Result<File> {
    let mut options = File::options();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        options
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(windows))]
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(!meta.is_symlink(), "无效的续传路径")
    }
    let file = options.open(path)?;
    ensure!(file.metadata()?.is_file(), "无效的续传文件");
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The handle remains open with exclusive sharing for the entire write.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        ensure!(
            info.nNumberOfLinks == 1 && info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "拒绝链接形式的续传文件"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(file.metadata()?.nlink() == 1);
        file.try_lock()?;
    }
    Ok(file)
}
pub(super) fn receive(
    mut socket: TcpStream,
    s: &Session,
    dir: &Path,
    batch: &mut Batch,
    c: &Control,
    mut progress: impl FnMut(usize, usize),
) -> Result<PathBuf> {
    let raw = read_frame(&mut socket, 16384)?;
    verify(&s.peer, &raw, &read_frame(&mut socket, 1024)?)?;
    let h: Header = serde_json::from_slice(&raw)?;
    let time = now()?;
    ensure!(
        h.version == 6
            && h.session_id == s.id
            && h.action == "send_stream"
            && (time - 120..=time + 30).contains(&h.sent_at)
    );
    ensure!(
        valid_id(&h.request_id) && batch.ids.insert(h.request_id.clone()),
        "重复或无效的请求编号"
    );
    let size = h.file_size;
    ensure!(
        size <= MAX_FILE
            && h.chunk_size == CHUNK
            && batch.ids.len() <= MAX_FILES
            && size <= MAX_BYTES - batch.bytes,
        "续传超出批次限制"
    );
    batch.bytes += size;
    let m = material(&h, s)?;
    let info = h.crypt(&m, None, &dec(&h.encrypted_filename)?, false)?;
    ensure!(info.len() > 32);
    let name = std::str::from_utf8(&info[32..])?;
    ensure!(valid(name), "无法保存该文件名");
    let part = dir.join(format!(".cipherdrop-{}.part", hex::encode(&info[..32])));
    let mut file = open_part(&part)?;
    let offered = usize::try_from(file.metadata()?.len())?.min(size) / CHUNK * CHUNK;
    let ch = Channel::new(&m, &raw);
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(WAIT))?;
    ch.put(&mut socket, "offset", offered, &[])?;
    let mut hash = hash_prefix(&mut file, offered, c)?;
    let mut proof = [0; 32];
    socket.read_exact(&mut proof)?;
    ensure!(
        ch.get(&mut socket, "proposal", &proof)? == offered,
        "续传校验请求异常"
    );
    let offset = if ch
        .mac("prefix", offered, &hash.clone().finish())
        .verify_slice(&proof)
        .is_ok()
    {
        offered
    } else {
        hash = Sha256::new();
        file.rewind()?;
        0
    };
    file.set_len(offset as u64)?;
    ch.put(&mut socket, "accepted", offset, &[])?;
    socket.set_read_timeout(Some(Duration::from_secs(60)))?;
    progress(offset, size);
    let mut ciphertext = vec![0; CHUNK.min(size) + 16];
    let mut heartbeat = 0;
    for i in offset / CHUNK..h.count() {
        let n = CHUNK.min(size - i * CHUNK);
        loop {
            c.check()?;
            let mut len = [0; 4];
            socket.read_exact(&mut len)?;
            let len = u32::from_be_bytes(len) as usize;
            if len == 0 {
                ensure!(ch.get(&mut socket, "pause", &[])? == heartbeat);
                heartbeat += 1;
                continue;
            }
            ensure!(len == n + 16, "续传分块长度无效");
            break;
        }
        socket.read_exact(&mut ciphertext[..n + 16])?;
        let data = h.crypt(&m, Some(i), &ciphertext[..n + 16], false)?;
        file.write_all(&data)?;
        hash.update(&data);
        progress(i * CHUNK + n, size);
    }
    let digest = hash.finish();
    ensure!(
        ch.get(&mut socket, "complete", &digest)? == size,
        "文件完整性确认失败"
    );
    c.check()?;
    file.sync_all()?;
    drop(file);
    let mut dest = dir.join(name);
    if dest.exists() {
        dest = dir.join(format!("{}-{name}", &h.request_id[..8]))
    }
    let temp = tempfile::TempPath::try_from_path(&part)?;
    if let Err(e) = temp.persist_noclobber(&dest) {
        let _ = e.path.keep();
        return Err(e.error.into());
    }
    ch.put(&mut socket, "saved", size, &digest)
        .context("文件已保存，但回执发送失败")?;
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linked_checkpoints_are_rejected() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let other = dir.path().join("other");
        let part = dir.path().join("sample.part");
        std::fs::write(&other, "preserve")?;
        std::fs::hard_link(&other, &part)?;
        assert!(open_part(&part).is_err());
        assert_eq!(std::fs::read(other)?, b"preserve");
        Ok(())
    }
}
