use super::{App, Preferences, model};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::Path,
};

#[derive(Serialize, Deserialize)]
pub struct Entry {
    sent: bool,
    name: String,
    bytes: Option<u64>,
    time: String,
}
impl Entry {
    pub fn completed(path: &Path, sent: bool) -> Self {
        Self {
            sent,
            name: path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            bytes: path.metadata().ok().map(|m| m.len()),
            time: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        }
    }
    fn label(&self) -> String {
        let size = match self.bytes {
            Some(n) if n < 1024 => format!("{n} B"),
            Some(n) if n < 1048576 => format!("{:.1} KiB", n as f64 / 1024.),
            Some(n) => format!("{:.2} MiB", n as f64 / 1048576.),
            None => "大小未知".into(),
        };
        format!("{}    ·    {}    ·    {}", self.time, size, self.name)
    }
}

pub enum Update {
    Load,
    Append(Entry),
    Clear,
}
fn update(dir: &Path, op: Update) -> Result<Vec<Entry>> {
    fs::create_dir_all(dir)?;
    let lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("history.lock"))?;
    if matches!(op, Update::Append(_)) {
        lock.lock()?
    } else {
        lock.try_lock()?
    }
    let path = dir.join("history.json");
    if matches!(op, Update::Clear) {
        if path.try_exists()? {
            fs::remove_file(path)?
        }
        return Ok(vec![]);
    }
    let mut entries: Vec<Entry> = if path.try_exists()? {
        serde_json::from_slice(&fs::read(&path)?)?
    } else {
        vec![]
    };
    if let Update::Append(entry) = op {
        entries.insert(0, entry);
        entries.truncate(100);
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut tmp, &serde_json::to_vec(&entries)?)?;
        tmp.persist(path)?;
    }
    Ok(entries)
}
fn apply(op: Update) -> Result<Vec<Entry>> {
    Preferences::path()
        .context("无法定位本地数据目录")
        .and_then(|p| update(p.parent().unwrap(), op))
}
pub fn record(path: &Path, send: bool) -> Result<()> {
    apply(Update::Append(Entry::completed(path, send)))?;
    Ok(())
}
pub fn refresh(a: &App, op: Update) {
    match apply(op) {
        Ok(rows) => {
            a.set_history_error("".into());
            a.set_history(model(rows.iter().map(Entry::label).collect()));
            a.set_directions(
                std::rc::Rc::new(slint::VecModel::from(
                    rows.iter().map(|e| e.sent).collect::<Vec<_>>(),
                ))
                .into(),
            );
        }
        Err(e) => a.set_history_error(format!("无法更新本机记录 · {e}").into()),
    }
}
#[test]
fn history_is_bounded_and_clearable() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    for i in 0..102 {
        let entry = Entry::completed(&dir.join(format!("文件{i}")), i % 2 == 0);
        update(dir, Update::Append(entry))?;
    }
    let rows = update(dir, Update::Load)?;
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[0].name, "文件101");
    assert!(!rows[0].sent);
    assert_eq!(rows[99].name, "文件2");
    let stored: serde_json::Value = serde_json::from_slice(&fs::read(dir.join("history.json"))?)?;
    assert_eq!(stored[0]["name"], "文件101");
    assert_eq!(stored[0].as_object().unwrap().len(), 4);
    update(dir, Update::Clear)?;
    assert!(!dir.join("history.json").exists());
    Ok(())
}
