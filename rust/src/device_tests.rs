use super::{
    device::{DeviceMode, Store},
    pair, stream,
};
use anyhow::{Result, ensure};
use std::{
    fs,
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

fn identity(tmp: &tempfile::TempDir, name: &str) -> Result<DeviceMode> {
    let store = Store::new(tmp.path().join(name));
    let local_id = store.generate(None)?.id;
    Ok(DeviceMode {
        store,
        local_id,
        expected: None,
    })
}
fn test_socket(s: TcpStream) -> Result<TcpStream> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(s)
}
fn connect(
    a: &DeviceMode,
    b: &DeviceMode,
    manual: bool,
    remember: bool,
) -> Result<(pair::Session, pair::Session)> {
    let l = TcpListener::bind("127.0.0.1:0")?;
    let address = l.local_addr()?;
    let peer_id = b.local_id.clone();
    let b = b.clone();
    let expected = a.local_id.clone();
    let rx = thread::spawn(move || -> Result<_> {
        let mut shown = None;
        let session = pair::negotiate(test_socket(l.accept()?.0)?, false, Some(&b), |p| {
            ensure!(p.fingerprint == Some(expected));
            shown = Some(p.code);
            Ok(remember)
        })?;
        Ok((session, shown))
    });
    let mut shown = None;
    let sender = pair::negotiate(
        test_socket(TcpStream::connect(address)?)?,
        true,
        Some(a),
        |p| {
            ensure!(p.fingerprint.as_ref() == Some(&peer_id));
            shown = Some(p.code);
            Ok(remember)
        },
    );
    let receiver = rx.join().unwrap();
    let sender = sender?;
    let (receiver, other) = receiver?;
    ensure!(shown == other && manual == shown.is_some());
    ensure!(sender.id == receiver.id);
    Ok((sender, receiver))
}

#[test]
fn mutual_identity_transfer_reconnect_and_revocation() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut a = identity(&tmp, "a")?;
    let b = identity(&tmp, "b")?;
    connect(&a, &b, true, false)?;
    assert!(a.store.load()?.unwrap().trusted.is_empty());
    let (first, _) = connect(&a, &b, true, true)?;
    a.expected = Some(b.local_id.clone());
    let (sender, receiver) = connect(&a, &b, false, false)?;
    assert_ne!(first.id, sender.id);
    let dir = tmp.path().join("received");
    fs::create_dir(&dir)?;
    let l = TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    let worker = thread::spawn(move || -> Result<_> {
        let mut batch = stream::Batch::default();
        stream::receive(
            test_socket(l.accept()?.0)?,
            &receiver,
            &dir,
            &mut batch,
            |_, _| {},
        )
    });
    let file = tmp.path().join("测试.txt");
    fs::write(&file, "verified")?;
    stream::send(
        test_socket(TcpStream::connect(addr)?)?,
        &sender,
        &file,
        false,
        |_, _| {},
    )?;
    assert_eq!(fs::read(worker.join().unwrap()?.unwrap())?, b"verified");
    b.store.forget(&a.local_id)?;
    connect(&a, &b, true, false)?;
    assert!(b.store.load()?.unwrap().trusted.is_empty());
    a.store.forget(&b.local_id)?;
    assert!(
        connect(&a, &b, false, false)
            .err()
            .unwrap()
            .to_string()
            .contains("撤销")
    );
    Ok(())
}

#[test]
fn pin_rejects_other_device_and_rotated_key() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut a = identity(&tmp, "a")?;
    let mut b = identity(&tmp, "b")?;
    connect(&a, &b, true, true)?;
    a.expected = Some(b.local_id.clone());
    let other = identity(&tmp, "other")?;
    assert!(
        connect(&a, &other, false, false)
            .err()
            .unwrap()
            .to_string()
            .contains("指纹")
    );
    let new = b.store.generate(Some(&b.local_id))?;
    assert!(new.trusted.is_empty());
    assert_ne!(new.id, b.local_id);
    b.local_id = new.id;
    assert!(
        connect(&a, &b, false, false)
            .err()
            .unwrap()
            .to_string()
            .contains("指纹")
    );
    Ok(())
}

#[test]
fn damaged_store_does_not_silently_replace_keys() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = identity(&tmp, "a")?;
    let path = tmp.path().join("a/device.dpapi");
    let mut bytes = fs::read(&path)?;
    let der = a.store.load()?.unwrap().key.private_key_to_pkcs8()?;
    assert!(!bytes.windows(der.len()).any(|v| v == der));
    bytes.truncate(bytes.len() / 2);
    fs::write(&path, &bytes)?;
    assert!(a.store.load().is_err());
    assert!(a.store.generate(None).is_err());
    assert_eq!(fs::read(path)?, bytes);
    Ok(())
}

#[test]
fn cancelled_pairing_does_not_record_trust() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = identity(&tmp, "a")?;
    let b = identity(&tmp, "b")?;
    let l = TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    let remote = b.clone();
    let t = thread::spawn(move || {
        pair::negotiate(test_socket(l.accept()?.0)?, false, Some(&remote), |_| {
            Ok(true)
        })
    });
    let result = pair::negotiate(
        test_socket(TcpStream::connect(addr)?)?,
        true,
        Some(&a),
        |_| anyhow::bail!("用户取消"),
    );
    assert!(result.err().unwrap().to_string().contains("用户取消"));
    assert!(t.join().unwrap().is_err());
    assert!(a.store.load()?.unwrap().trusted.is_empty());
    assert!(b.store.load()?.unwrap().trusted.is_empty());
    Ok(())
}

#[test]
fn no_automatic_downgrade_to_temporary_mode() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = identity(&tmp, "a")?;
    let l = TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    let t = thread::spawn(move || {
        pair::negotiate(test_socket(l.accept()?.0)?, false, None, |_| {
            panic!("unexpected approval")
        })
    });
    let result = pair::negotiate(
        test_socket(TcpStream::connect(addr)?)?,
        true,
        Some(&a),
        |_| panic!("unexpected approval"),
    );
    assert!(result.is_err());
    assert!(
        t.join()
            .unwrap()
            .err()
            .unwrap()
            .to_string()
            .contains("模式不同")
    );
    Ok(())
}
