use crate::pair::*;
use anyhow::{Context, Result, ensure};
use openssl::{
    encrypt::{Decrypter, Encrypter},
    hash::MessageDigest,
    rsa::Padding,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
mod resume;
pub(crate) use resume::send as send_resumable;
const INFO: &str = "cipherdrop/stream/v5";
pub(crate) const LIMIT: usize = 100 * 1024 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    action: String,
    session_id: String,
    request_id: String,
    sent_at: i64,
    cipher: String,
    chunk_size: usize,
    file_size: usize,
    salt: String,
    encrypted_key: String,
    encrypted_filename: String,
}
fn now() -> Result<i64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64)
}
fn valid(name: &str) -> bool {
    let stem = name.split('.').next().unwrap().trim().to_ascii_uppercase();
    !name.to_ascii_lowercase().starts_with(".cipherdrop-")
        && (1..=255).contains(&name.len())
        && !name.ends_with([' ', '.'])
        && !name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        && !name.chars().any(char::is_control)
        && !matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        )
        && !((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.chars().count() == 4
            && stem.ends_with(char::is_numeric))
}
impl Header {
    fn info(&self) -> &'static str {
        if self.version == 6 {
            "cipherdrop/stream/v6"
        } else {
            INFO
        }
    }
    fn count(&self) -> usize {
        self.file_size.div_ceil(self.chunk_size).max(1)
    }
    fn wire(&self, len: usize) -> usize {
        4 + len + self.file_size + 20 * self.count()
    }
    fn material(&self, key: &[u8]) -> Result<[u8; 56]> {
        let salt = dec(&self.salt)?;
        ensure!(salt.len() == 16 && key.len() == 32);
        let mut out = [0; 56];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&salt), key)
            .expand(self.info().as_bytes(), &mut out)
            .unwrap();
        Ok(out)
    }
    fn crypt(
        &self,
        m: &[u8; 56],
        index: Option<usize>,
        bytes: &[u8],
        sending: bool,
    ) -> Result<Vec<u8>> {
        let cipher = match self.cipher.as_str() {
            "aes-256-gcm" => Cipher::aes_256_gcm(),
            "chacha20-poly1305" => Cipher::chacha20_poly1305(),
            _ => anyhow::bail!("未知算法"),
        };
        let mut nonce = [0; 12];
        let aad = if let Some(i) = index {
            nonce.copy_from_slice(&m[32..44]);
            for (n, b) in nonce[4..].iter_mut().zip((i as u64).to_be_bytes()) {
                *n ^= b
            }
            format!(
                "{}|chunk|{}|{}|{i}|{}",
                self.info(),
                self.request_id,
                self.cipher,
                u8::from(i + 1 == self.count())
            )
        } else {
            nonce.copy_from_slice(&m[44..]);
            format!("{}|name|{}|{}", self.info(), self.request_id, self.cipher)
        };
        if sending {
            let mut tag = [0; 16];
            let mut out = encrypt_aead(
                cipher,
                &m[..32],
                Some(&nonce),
                aad.as_bytes(),
                bytes,
                &mut tag,
            )?;
            out.extend(tag);
            Ok(out)
        } else {
            ensure!(bytes.len() >= 16);
            let (data, tag) = bytes.split_at(bytes.len() - 16);
            decrypt_aead(cipher, &m[..32], Some(&nonce), aad.as_bytes(), data, tag)
                .context("文件认证失败")
        }
    }
}
fn http(r: &mut impl Read) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    for byte in r.take(16384).bytes() {
        b.push(byte?);
        if b.ends_with(b"\r\n\r\n") {
            return Ok(b);
        }
    }
    anyhow::bail!("HTTP 头不完整")
}
fn header<'a>(h: &[httparse::Header<'a>], key: &str) -> Result<&'a str> {
    let mut it = h.iter().filter(|x| x.name.eq_ignore_ascii_case(key));
    let b = it.next().context("HTTP 字段缺失")?.value;
    ensure!(it.next().is_none());
    Ok(std::str::from_utf8(b)?)
}
fn prepare(
    s: &Session,
    size: usize,
    chacha: bool,
    version: u8,
    metadata: &[u8],
) -> Result<(Header, [u8; 56])> {
    let key = random::<32>()?;
    let mut wrap = Encrypter::new(&s.peer)?;
    wrap.set_rsa_padding(Padding::PKCS1_OAEP)?;
    wrap.set_rsa_oaep_md(MessageDigest::sha256())?;
    wrap.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let mut wrapped = vec![0; s.peer.size()];
    let n = wrap.encrypt(&key, &mut wrapped)?;
    let mut h = Header {
        version,
        action: "send_stream".into(),
        session_id: s.id.clone(),
        request_id: hex::encode(random::<16>()?),
        sent_at: now()?,
        cipher: if chacha {
            "chacha20-poly1305"
        } else {
            "aes-256-gcm"
        }
        .into(),
        file_size: size,
        chunk_size: 1024 * 1024,
        salt: enc(random::<16>()?),
        encrypted_key: enc(&wrapped[..n]),
        encrypted_filename: String::new(),
    };
    let m = h.material(&key)?;
    h.encrypted_filename = enc(h.crypt(&m, None, metadata, true)?);
    Ok((h, m))
}
pub fn send(
    mut socket: TcpStream,
    s: &Session,
    path: &Path,
    chacha: bool,
    mut progress: impl FnMut(usize, usize),
) -> Result<String> {
    let mut f = File::open(path)?;
    let size = usize::try_from(f.metadata()?.len())?;
    ensure!(size <= LIMIT, "文件超过 100 MiB");
    let name = path
        .file_name()
        .and_then(|x| x.to_str())
        .context("文件名无效")?;
    ensure!(valid(name), "文件名无效");
    let (h, m) = prepare(s, size, chacha, 5, name.as_bytes())?;
    let raw = serde_json::to_vec(&h)?;
    write!(
        socket,
        "POST /transfer/stream HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nX-Transfer-Session: {}\r\nX-Transfer-Signature: {}\r\n\r\n",
        socket.peer_addr()?,
        h.wire(raw.len()),
        s.id,
        enc(sign(&s.own, &raw)?)
    )?;
    frame(&mut socket, &raw)?;
    let mut buf = vec![0; h.chunk_size.min(size)];
    for i in 0..h.count() {
        buf.truncate(h.chunk_size.min(size - i * h.chunk_size));
        f.read_exact(&mut buf)?;
        frame(&mut socket, &h.crypt(&m, Some(i), &buf, true)?)?;
        progress(i * h.chunk_size + buf.len(), size);
    }
    let receipt = response(socket)?;
    ensure!(
        receipt["transfer_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty()),
        "回执无效"
    );
    Ok(name.into())
}
fn response(socket: TcpStream) -> Result<serde_json::Value> {
    let mut r = BufReader::new(socket);
    let b = http(&mut r)?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut res = httparse::Response::new(&mut headers);
    ensure!(
        res.parse(&b)?.is_complete() && matches!(res.code, Some(200 | 201)),
        "接收端拒绝文件"
    );
    let n: usize = header(res.headers, "Content-Length")?.parse()?;
    ensure!(n <= 16384);
    let mut data = vec![0; n];
    r.read_exact(&mut data)?;
    let receipt: serde_json::Value = serde_json::from_slice(&data)?;
    Ok(receipt)
}

pub fn close(mut socket: TcpStream, s: &Session) -> Result<()> {
    let body = serde_json::to_vec(&serde_json::json!({
    "version":4, "session_id":s.id, "request_id":hex::encode(random::<16>()?), "sent_at":now()?,
    "action":"close","envelope":null
    }))?;
    write!(
        socket,
        "POST /session/close HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Transfer-Session: {}\r\nX-Transfer-Signature: {}\r\n\r\n",
        socket.peer_addr()?,
        body.len(),
        s.id,
        enc(sign(&s.own, &body)?)
    )?;
    socket.write_all(&body)?;
    ensure!(response(socket)?["closed"] == true, "未收到会话关闭确认");
    Ok(())
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Close {
    version: u8,
    session_id: String,
    request_id: String,
    sent_at: i64,
    action: String,
    envelope: (),
}
fn close_request(s: &Session, body: &[u8], sig: &[u8]) -> Result<()> {
    verify(&s.peer, body, sig)?;
    let v: Close = serde_json::from_slice(body)?;
    let time = now()?;
    let () = v.envelope;
    ensure!(
        v.version == 4
            && v.action == "close"
            && v.session_id == s.id
            && (time - 120..=time + 30).contains(&v.sent_at)
            && valid_id(&v.request_id),
        "关闭请求无效"
    );
    Ok(())
}
fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}
#[derive(Default)]
pub struct Batch {
    ids: std::collections::HashSet<String>,
    bytes: usize,
}
fn material(h: &Header, s: &Session) -> Result<[u8; 56]> {
    let mut unwrap = Decrypter::new(&s.own)?;
    unwrap.set_rsa_padding(Padding::PKCS1_OAEP)?;
    unwrap.set_rsa_oaep_md(MessageDigest::sha256())?;
    unwrap.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let mut key = vec![0; s.own.size()];
    let n = unwrap.decrypt(&dec(&h.encrypted_key)?, &mut key)?;
    let m = h.material(&key[..n])?;
    Ok(m)
}
#[cfg(test)]
pub fn receive(
    socket: TcpStream,
    s: &Session,
    dir: &Path,
    batch: &mut Batch,
    progress: impl FnMut(usize, usize),
) -> Result<Option<PathBuf>> {
    receive_with(socket, s, dir, batch, &crate::Control::default(), progress)
}
pub fn receive_with(
    mut socket: TcpStream,
    s: &Session,
    dir: &Path,
    batch: &mut Batch,
    control: &crate::Control,
    mut progress: impl FnMut(usize, usize),
) -> Result<Option<PathBuf>> {
    let mut magic = [0; 4];
    socket.read_exact(&mut magic)?;
    if &magic == b"CDR6" {
        ensure!(control.resumable, "请在接收端开启续传模式");
        return resume::receive(socket, s, dir, batch, control, progress).map(Some);
    }
    let mut r = BufReader::new((&magic[..]).chain(&mut socket));
    let b = http(&mut r)?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    ensure!(
        req.parse(&b)?.is_complete()
            && req.method == Some("POST")
            && matches!(req.path, Some("/transfer/stream" | "/session/close"))
    );
    ensure!(
        !req.headers
            .iter()
            .any(|x| x.name.eq_ignore_ascii_case("Transfer-Encoding"))
    );
    ensure!(header(req.headers, "X-Transfer-Session")? == s.id);
    let length: usize = header(req.headers, "Content-Length")?.parse()?;
    let sig = dec(header(req.headers, "X-Transfer-Signature")?)?;
    let kind = header(req.headers, "Content-Type")?;
    if req.path == Some("/session/close") {
        ensure!(kind == "application/json" && length <= 16384);
        let mut body = vec![0; length];
        r.read_exact(&mut body)?;
        close_request(s, &body, &sig)?;
        write!(
            socket,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{{\"closed\":true}}"
        )?;
        return Ok(None);
    }
    ensure!(!control.resumable, "发送方未开启续传，请统一两端的续传设置");
    ensure!(kind == "application/octet-stream");
    let raw = read_frame(&mut r, 16384)?;
    verify(&s.peer, &raw, &sig)?;
    let h: Header = serde_json::from_slice(&raw)?;
    let time = now()?;
    ensure!(
        h.version == 5
            && h.action == "send_stream"
            && h.session_id == s.id
            && (time - 120..=time + 30).contains(&h.sent_at)
    );
    ensure!(
        valid_id(&h.request_id) && batch.ids.insert(h.request_id.clone()),
        "重复或无效的请求编号"
    );
    ensure!(
        batch.ids.len() <= crate::MAX_FILES
            && h.file_size <= crate::COMPAT_BYTES.saturating_sub(batch.bytes),
        "超出单次配对限额"
    );
    batch.bytes += h.file_size;
    ensure!(
        h.file_size <= LIMIT
            && (4096..=4194304).contains(&h.chunk_size)
            && length == h.wire(raw.len()),
        "文件长度异常或超过 100 MiB"
    );
    let m = material(&h, s)?;
    let name = String::from_utf8(h.crypt(&m, None, &dec(&h.encrypted_filename)?, false)?)?;
    ensure!(valid(&name), "无法保存该文件名");
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    for i in 0..h.count() {
        let n = h.chunk_size.min(h.file_size - i * h.chunk_size);
        let data = read_frame(&mut r, n + 16)?;
        ensure!(data.len() == n + 16);
        tmp.write_all(&h.crypt(&m, Some(i), &data, false)?)?;
        progress(i * h.chunk_size + n, h.file_size);
    }
    tmp.as_file().sync_all()?;
    let mut dest = dir.join(&name);
    if dest.exists() {
        dest = dir.join(format!("{}-{name}", &h.request_id[..8]))
    }
    tmp.persist_noclobber(&dest)?;
    let body = serde_json::json!({"transfer_id":h.request_id}).to_string();
    write!(socket,"HTTP/1.1 201 Created\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).context("文件已保存，但回执发送失败")?;
    Ok(Some(dest))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unsafe_names() {
        for name in [
            "",
            ".",
            "..",
            "../file",
            "x\\y",
            "C:secret",
            "doc:stream",
            "aux.TXT",
            "COM1",
            "foo.",
            "file ",
            "LPT².txt",
        ] {
            assert!(!valid(name), "{name}")
        }
        assert!(valid("照片 01.jpg"));
        assert!(!valid(&"汉".repeat(86)));
    }
    #[test]
    fn frame_limits() {
        assert!(read_frame(&mut &b"\xff\xff\xff\xff"[..], 16384).is_err());
        assert!(read_frame(&mut &b"\0\0\0\x02x"[..], 16384).is_err());
    }
    #[test]
    fn chunk_authentication() {
        for algo in ["aes-256-gcm", "chacha20-poly1305"] {
            let mut h = Header {
                version: 5,
                action: "send_stream".into(),
                session_id: "0".repeat(32),
                request_id: "a".repeat(32),
                sent_at: 0,
                cipher: algo.into(),
                file_size: 4097,
                chunk_size: 4096,
                salt: enc([0; 16]),
                encrypted_key: String::new(),
                encrypted_filename: String::new(),
            };
            let m = h.material(&[42; 32]).unwrap();
            let mut data = h.crypt(&m, Some(0), b"test", true).unwrap();
            assert_eq!(h.crypt(&m, Some(0), &data, false).unwrap(), b"test");
            assert!(h.crypt(&m, None, &data, false).is_err());
            assert!(h.crypt(&m, Some(1), &data, false).is_err());
            h.file_size = 4;
            assert!(h.crypt(&m, Some(0), &data, false).is_err());
            h.file_size = 4097;
            data[0] ^= 1;
            assert!(h.crypt(&m, Some(0), &data, false).is_err());
        }
    }
    #[test]
    fn empty_file_has_final_frame() {
        let h = Header {
            version: 5,
            action: "send_stream".into(),
            session_id: "0".repeat(32),
            request_id: "a".repeat(32),
            sent_at: 0,
            cipher: "aes-256-gcm".into(),
            file_size: 0,
            chunk_size: 4096,
            salt: enc([0; 16]),
            encrypted_key: String::new(),
            encrypted_filename: String::new(),
        };
        assert_eq!(h.count(), 1);
        assert_eq!(h.wire(100), 124);
    }
}
#[cfg(test)]
mod resume_tests;
