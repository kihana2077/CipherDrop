use super::*;
use crate::{Control, pair};
use std::{
    fs,
    net::TcpListener,
    thread,
    time::{Duration, Instant},
};
const M: usize = 1048576;

// Each attempt performs a new pairing. The receiver cannot rely on session state
// from a previous connection to authenticate cached bytes.
fn attempt(path: &Path, dir: &Path, interrupt: bool, pause: bool, chacha: bool) -> Result<usize> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let target = dir.to_path_buf();
    let receiver = thread::spawn(move || -> Result<_> {
        let session = pair::pair(listener.accept()?.0, false, |_| Ok(()))?;
        let mut first = None;
        let received = receive_with(
            listener.accept()?.0,
            &session,
            &target,
            &mut Batch::default(),
            &Control::with_resume(true),
            |done, _| {
                first.get_or_insert(done);
            },
        )?;
        Ok((first, received))
    });
    let session = pair::pair(TcpStream::connect(addr)?, true, |_| Ok(()))?;
    let c = std::sync::Arc::new(Control::with_resume(true));
    let mut first = None;
    let mut paused = None;
    let send_result = send_resumable(
        TcpStream::connect(addr)?,
        &session,
        path,
        chacha,
        &c,
        |done, _| {
            if let Some(t) = paused.take() {
                assert!(Instant::now().duration_since(t) >= Duration::from_millis(210))
            }
            if first.is_none() {
                first = Some(done);
                if pause {
                    c.pause(true);
                    paused = Some(Instant::now());
                    let wake = c.clone();
                    thread::spawn(move || {
                        thread::sleep(Duration::from_millis(240));
                        wake.pause(false);
                    });
                }
            }
            if interrupt && done >= 2 * M {
                c.cancel()
            }
        },
    );
    let result = receiver.join().unwrap();
    if interrupt {
        assert!(send_result.is_err() && result.is_err());
        assert!(!dir.join(path.file_name().unwrap()).exists());
    } else {
        send_result?;
        let (seen, saved) = result?;
        assert_eq!(seen, first);
        assert_eq!(fs::read(path)?, fs::read(saved.unwrap())?);
        assert!(paused.is_none());
    }
    Ok(first.unwrap())
}

#[test]
fn interrupted_reconnect_and_pause() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("received");
    fs::create_dir(&dir)?;
    let path = tmp.path().join("示例.bin");
    fs::write(&path, vec![9; 3 * M + 417])?;
    assert_eq!(attempt(&path, &dir, true, false, false)?, 0);
    let part = dir.read_dir()?.next().unwrap()?.path();
    assert_eq!(part.metadata()?.len(), (2 * M) as u64);
    assert_eq!(attempt(&path, &dir, false, true, true)?, 2 * M);
    assert!(!part.exists());
    Ok(())
}
#[test]
fn modified_prefix_and_corrupt_cache_restart() -> Result<()> {
    for change_source in [false, true] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("out");
        fs::create_dir(&dir)?;
        let path = tmp.path().join("sample");
        fs::write(&path, vec![2; 3 * M])?;
        attempt(&path, &dir, true, false, true)?;
        let part = dir.read_dir()?.next().unwrap()?.path();
        let mut f = File::options()
            .write(true)
            .open(if change_source { &path } else { &part })?;
        use std::io::{Seek, SeekFrom};
        f.seek(SeekFrom::Start(M as u64))?;
        f.write_all(&[255])?;
        drop(f);
        assert_eq!(attempt(&path, &dir, false, false, false)?, 0);
    }
    Ok(())
}
#[test]
fn empty_file_and_collision() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("out");
    fs::create_dir(&dir)?;
    let path = tmp.path().join("empty.txt");
    fs::write(&path, [])?;
    let old = dir.join("empty.txt");
    fs::write(&old, "existing")?;
    attempt(&path, &dir, false, false, false)?;
    assert_eq!(fs::read(old)?, b"existing");
    Ok(())
}
