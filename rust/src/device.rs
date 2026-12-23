//! Persistent identity is separate from v2 temporary sessions.
use anyhow::{Context, Result, ensure};
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::Rsa;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) fn fingerprint(key: &PKey<Public>) -> Result<String> {
    Ok(hex::encode(Sha256::digest(key.public_key_to_der()?)))
}

#[cfg(windows)]
fn protect(input: &[u8], seal: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    ensure!(!input.is_empty(), "设备密钥为空");
    let source = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into()?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut result = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI reads source during the call and returns a LocalAlloc buffer.
    // Omitting LOCAL_MACHINE keeps protection scoped to the Windows account.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &source,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut result,
            )
        } else {
            CryptUnprotectData(
                &source,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut result,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .context("当前 Windows 用户无法访问设备密钥");
        }
        ensure!(!result.pbData.is_null());
        let bytes = std::slice::from_raw_parts_mut(result.pbData, result.cbData as usize);
        let copy = bytes.to_vec();
        if !seal {
            for byte in bytes {
                std::ptr::write_volatile(byte, 0)
            }
        }
        LocalFree(result.pbData.cast());
        Ok(copy)
    }
}
#[cfg(not(windows))]
fn protect(_: &[u8], _: bool) -> Result<Vec<u8>> {
    anyhow::bail!("设备模式目前仅支持 Windows")
}

#[derive(Clone)]
pub struct Store(PathBuf);
pub struct Device {
    pub(crate) key: PKey<Private>,
    pub id: String,
    pub trusted: Vec<String>,
}
impl Device {
    fn new(key: PKey<Private>, trusted: Vec<String>) -> Result<Self> {
        let id = hex::encode(Sha256::digest(key.public_key_to_der()?));
        Ok(Self { key, id, trusted })
    }
    fn generate() -> Result<Self> {
        Self::new(PKey::from_rsa(Rsa::generate(2048)?)?, vec![])
    }
    fn save(&self, path: &Path) -> Result<()> {
        let mut bytes = self.key.private_key_to_pkcs8()?;
        let mut raw = Vec::with_capacity(4 + bytes.len() + 32 * self.trusted.len());
        raw.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        raw.extend_from_slice(&bytes);
        for b in &mut bytes {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
        for id in &self.trusted {
            raw.extend(hex::decode(id)?)
        }
        let protected = protect(&raw, true);
        for b in &mut raw {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
        let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
        file.write_all(&protected?)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        Ok(())
    }
    fn decode(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() >= 4);
        let n = u32::from_be_bytes(raw[..4].try_into()?) as usize;
        ensure!(n <= raw.len() - 4 && (raw.len() - 4 - n) % 32 == 0);
        let key = PKey::private_key_from_pkcs8(&raw[4..4 + n])?;
        key.rsa()?.check_key()?;
        Self::new(
            key,
            raw[4 + n..].chunks_exact(32).map(hex::encode).collect(),
        )
    }
}
impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }
    fn lock(&self) -> Result<File> {
        fs::create_dir_all(&self.0)?;
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.0.join("device.lock"))?;
        lock.try_lock().context("另一个窗口正在更新设备，请重试")?;
        Ok(lock)
    }
    fn path(&self) -> PathBuf {
        self.0.join("device.dpapi")
    }
    fn read(&self) -> Result<Device> {
        let mut raw = protect(&fs::read(self.path())?, false)?;
        let device = Device::decode(&raw);
        for b in &mut raw {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
        device
    }
    pub fn load(&self) -> Result<Option<Device>> {
        let _guard = self.lock()?;
        if self.path().try_exists()? {
            Ok(Some(self.read()?))
        } else {
            Ok(None)
        }
    }
    pub fn generate(&self, expected: Option<&str>) -> Result<Device> {
        let _guard = self.lock()?;
        if self.path().try_exists()? {
            let current = self.read()?;
            ensure!(
                expected == Some(current.id.as_str()),
                "设备身份已变化，请刷新后再试"
            );
        } else {
            ensure!(expected.is_none(), "设备身份已移除")
        }
        let device = Device::generate()?;
        device.save(&self.path())?;
        Ok(device)
    }
    pub fn forget(&self, id: &str) -> Result<Device> {
        let _guard = self.lock()?;
        let mut device = self.read()?;
        device.trusted.retain(|s| s != id);
        device.save(&self.path())?;
        Ok(device)
    }
    pub(crate) fn confirm(&self, original: &Device, peer: &str, remember: bool) -> Result<()> {
        let _guard = self.lock()?;
        let mut current = self.read()?;
        ensure!(
            current.id == original.id && current.trusted == original.trusted,
            "配对期间设备身份或信任列表发生变化，请重试"
        );
        if remember && !current.trusted.iter().any(|s| s == peer) {
            ensure!(current.trusted.len() < 100, "最多保存 100 台设备");
            current.trusted.push(peer.to_string());
            current.save(&self.path())?;
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct DeviceMode {
    pub store: Store,
    pub local_id: String,
    pub expected: Option<String>,
}
