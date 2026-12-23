#![windows_subsystem = "windows"]
mod devices;
mod files;
mod history;
mod lan;
use cipherdrop::{Control, Event, Job, Transfer};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    cell::RefCell,
    path::PathBuf,
    rc::Rc,
    sync::{Arc, atomic::Ordering, mpsc},
    thread,
    time::{Duration, Instant},
};
slint::slint! {#[edition = "1.19"] export {App} from "src/ui.slint";}

fn model(items: Vec<String>) -> ModelRc<SharedString> {
    Rc::new(VecModel::from(
        items
            .into_iter()
            .map(SharedString::from)
            .collect::<Vec<_>>(),
    ))
    .into()
}
struct Task {
    control: Arc<Control>,
    answer: mpsc::Sender<bool>,
}
impl Drop for Task {
    fn drop(&mut self) {
        self.control.cancel()
    }
}
fn fail(a: &App, msg: &str) {
    a.set_failed(true);
    a.set_status(msg.into())
}
fn queue_view(a: &App, paths: &[PathBuf]) {
    let mut total = 0;
    let rows = paths
        .iter()
        .map(|p| {
            let n = p.metadata().map(|m| m.len()).unwrap_or_default();
            total += n;
            format!(
                "{}    ·    {:.2} MiB",
                p.file_name().unwrap_or_default().to_string_lossy(),
                n as f64 / 1048576.
            )
        })
        .collect();
    a.set_queue(model(rows));
    a.set_file_label(
        format!(
            "{} 个文件    ·    {:.2} MiB",
            paths.len(),
            total as f64 / 1048576.
        )
        .into(),
    );
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Preferences {
    #[serde(default)]
    remember: bool,
    dark: bool,
    chacha: bool,
    folder: PathBuf,
}
impl Preferences {
    fn path() -> Option<PathBuf> {
        Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("CipherDrop-Rust/settings.json"))
    }
    fn read() -> Option<Self> {
        serde_json::from_slice(&std::fs::read(Self::path()?).ok()?).ok()
    }
    fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let dir = path.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut tmp, self)?;
        tmp.persist(path)?;
        Ok(())
    }
}
fn main() -> Result<(), slint::PlatformError> {
    let app = App::new()?;
    devices::install(&app);
    let networks = Rc::new(lan::addresses());
    app.set_addresses(model(
        networks.iter().map(|(ip, _)| ip.to_string()).collect(),
    ));
    let home = PathBuf::from(std::env::var_os("USERPROFILE").unwrap_or_default()).join("Downloads");
    if home.is_dir() {
        app.set_folder(home.to_string_lossy().as_ref().into())
    } else {
        app.set_folder("请点击选择目录".into())
    }
    if let Some(settings) = Preferences::read() {
        app.set_remember(settings.remember);
        app.set_dark(settings.dark);
        app.set_chacha(settings.chacha);
        if settings.folder.is_dir() {
            app.set_folder(settings.folder.to_string_lossy().as_ref().into())
        }
    }
    let a = app.as_weak();
    app.on_refresh_history(move || history::refresh(&a.unwrap(), history::Update::Load));
    let a = app.as_weak();
    app.on_clear_history(move || history::refresh(&a.unwrap(), history::Update::Clear));
    let a = app.as_weak();
    app.on_choose_folder(move || {
        if let Some(p) = rfd::FileDialog::new().pick_folder() {
            a.unwrap().set_folder(p.to_string_lossy().as_ref().into());
        }
    });
    let file = Rc::new(RefCell::new(Vec::<PathBuf>::new()));
    let a = app.as_weak();
    files::install(&app, file.clone());
    let paths = file.clone();
    app.on_clear_files(move || {
        let a = a.unwrap();
        paths.borrow_mut().clear();
        queue_view(&a, &[]);
        a.set_status("".into());
        a.set_progress(0.);
    });
    let a = app.as_weak();
    let paths = file.clone();
    app.on_remove_file(move |index| {
        let a = a.unwrap();
        let mut paths = paths.borrow_mut();
        if (index as usize) < paths.len() {
            paths.remove(index as usize);
            queue_view(&a, &paths);
            a.set_status("".into());
            a.set_progress(0.);
        }
    });
    let task = Rc::new(RefCell::new(None::<Task>));
    let a = app.as_weak();
    let selected = file.clone();
    app.on_pick(move || {
        let a = a.unwrap();
        let dialog = rfd::FileDialog::new();
        if a.get_sending() {
            let Some(items) = dialog.pick_files() else {
                return;
            };
            files::add(&a, &selected, items);
            return;
        } else if let Some(p) = dialog.pick_folder() {
            a.set_folder(p.to_string_lossy().as_ref().into())
        } else {
            return;
        }
        a.set_status("".into());
        a.set_progress(0.);
    });
    let a = app.as_weak();
    let nets = networks.clone();
    app.on_scan(move || {
        let a = a.unwrap();
        let (ip, mask) = nets
            .get(a.get_network() as usize)
            .copied()
            .unwrap_or(nets[0]);
        a.set_scanning(true);
        a.set_failed(false);
        a.set_status("正在查找已开启接收的设备…".into());
        let w = a.as_weak();
        thread::spawn(move || {
            let result = lan::discover(ip, mask);
            let _ = w.upgrade_in_event_loop(move |a| {
                a.set_scanning(false);
                a.set_devices(model(vec![]));
                match result {
                    Ok(list) if !list.is_empty() => {
                        a.set_target(list[0].as_str().into());
                        a.set_status(
                            format!("找到 {} 台设备，请核对接收地址。", list.len()).into(),
                        );
                        a.set_devices(model(list))
                    }
                    Ok(_) => a.set_status("未发现设备，可以手动输入接收端地址。".into()),
                    Err(e) => fail(&a, &format!("无法搜索，可手动输入地址。{e}")),
                }
            });
        });
    });
    let a = app.as_weak();
    let running = task.clone();
    app.on_cancel(move || {
        let a = a.unwrap();
        a.set_code("".into());
        a.set_status("正在取消…".into());
        if let Some(t) = running.borrow_mut().as_mut() {
            t.control.cancel();
            let _ = t.answer.send(false);
        }
    });
    let a = app.as_weak();
    let running = task.clone();
    app.on_confirm(move |trust| {
        let a = a.unwrap();
        a.set_code("".into());
        a.set_status("已确认，等待对方完成配对…".into());
        if let Some(t) = running.borrow().as_ref() {
            let _ = t.answer.send(trust);
        }
    });
    let pending = file.clone();
    let a = app.as_weak();
    let running = task.clone();
    app.on_start(move || {
        let a = a.unwrap();
        if running.borrow().is_some() {
            return;
        }
        let local = networks
            .get(a.get_network() as usize)
            .unwrap_or(&networks[0])
            .0;
        let send = a.get_sending();
        let ip = if send {
            let Ok(ip) = a.get_target().trim().parse() else {
                fail(&a, "请输入接收端 IPv4 地址");
                return;
            };
            ip
        } else {
            local
        };
        let mode = match devices::mode(&a) {
            Ok(m) => m,
            Err(e) => {
                fail(&a, &e.to_string());
                return;
            }
        };
        let remember = a.get_remember();
        let count = file.borrow().len();
        let transfer = if send {
            if count == 0 {
                fail(&a, "请先选择要发送的文件");
                return;
            }
            Transfer::Send(file.borrow().clone())
        } else {
            Transfer::Receive(a.get_folder().as_str().into())
        };
        let job = Job {
            transfer,
            ip,
            chacha: a.get_chacha(),
        };
        a.set_results(model(vec![]));
        a.set_reviewing(false);
        let control = Arc::new(Control::default());
        let (answer, rx) = mpsc::channel();
        *running.borrow_mut() = Some(Task {
            control: control.clone(),
            answer,
        });
        a.set_busy(true);
        a.set_progress(0.);
        a.set_failed(false);
        a.set_status(
            if send {
                "正在连接接收端…"
            } else {
                "等待发送方连接，120 秒后自动停止。"
            }
            .into(),
        );
        let w = a.as_weak();
        let state = slint::Weak::clone(&w);
        let done = control.clone();
        if !send {
            let c = control.clone();
            thread::spawn(move || {
                while !c.listening.load(Ordering::Relaxed) && !c.cancelled() {
                    thread::sleep(Duration::from_millis(60))
                }
                if c.listening.load(Ordering::Relaxed) {
                    let _ = lan::advertise(local, c);
                }
            });
        }
        thread::spawn(move || {
            let mut start = Instant::now();
            let mut previous = None;
            let result = job.run_with_device(
                control,
                mode,
                |prompt| {
                    let _ = w.upgrade_in_event_loop(move |a| {
                        a.set_code(prompt.code.into());
                        a.set_remote_id(prompt.fingerprint.unwrap_or_default().into());
                        a.set_status("请核对另一台设备上的配对码，不一致请取消。".into());
                    });
                    let trust = rx
                        .recv_timeout(Duration::from_secs(120))
                        .map_err(|_| anyhow::anyhow!("配对确认超时"))?;
                    anyhow::ensure!(!done.cancelled(), "已取消");
                    Ok(trust)
                },
                |event| match event {
                    Event::Complete(path) => {
                        let missed = remember && history::record(&path, send).is_err();
                        let _ = w.upgrade_in_event_loop(move |a| {
                            if missed {
                                a.set_history_error("本批有记录未写入，文件传输不受影响".into());
                            }
                            let mut rows: Vec<_> =
                                a.get_results().iter().map(|s| s.to_string()).collect();
                            rows.insert(
                                0,
                                path.file_name()
                                    .unwrap_or_default()
                                    .to_string_lossy()
                                    .into_owned(),
                            );
                            let n = rows.len();
                            a.set_results(model(rows));
                            if !send {
                                a.set_reviewing(true);
                                a.set_status(
                                    format!("已保存 {n} 个文件，等待下一项或会话结束…").into(),
                                );
                            }
                        });
                    }
                    Event::Progress { index, done, size } => {
                        if previous != Some(index) {
                            previous = Some(index);
                            start = Instant::now();
                        }
                        let elapsed = start.elapsed().as_secs_f64();
                        let current = if size == 0 {
                            1.
                        } else {
                            done as f32 / size as f32
                        };
                        let fraction = if send {
                            (index as f32 + current) / count as f32
                        } else {
                            current
                        };
                        let speed = if elapsed > 0.15 {
                            format!("   ·   {:.1} MiB/s", done as f64 / 1048576. / elapsed)
                        } else {
                            String::new()
                        };
                        let label = if send {
                            format!("第 {} / {count} 个", index + 1)
                        } else {
                            format!("第 {} 个", index + 1)
                        };
                        let _ = w.upgrade_in_event_loop(move |a| {
                            a.set_progress(fraction);
                            a.set_status(format!("{label}   {:.0}%{speed}", current * 100.).into());
                        });
                    }
                },
            );
            let _ = state.upgrade_in_event_loop(move |a| {
                a.set_code("".into());
                a.set_busy(false);
                match result {
                    Ok(msg) => {
                        a.set_status(msg.into());
                        a.set_progress(1.);
                    }
                    Err(_) if done.cancelled() => {
                        a.set_status(
                            format!("已取消，已完成 {} 个文件", a.get_results().row_count()).into(),
                        );
                        a.set_progress(0.)
                    }
                    Err(e) => {
                        fail(&a, &format!("{e:#}"));
                        a.set_progress(0.)
                    }
                }
                a.invoke_finished();
            });
        });
    });
    let running = task.clone();
    let a = app.as_weak();
    app.on_finished(move || {
        running.borrow_mut().take();
        let a = a.unwrap();
        if a.get_persistent() {
            devices::refresh(&a);
        }
        let n = a.get_results().row_count();
        if a.get_sending() && n > 0 {
            let mut paths = pending.borrow_mut();
            paths.drain(..n);
            queue_view(&a, &paths);
            a.set_reviewing(paths.is_empty());
        }
    });
    app.run()?;
    if let Some(path) = Preferences::path() {
        let prefs = Preferences {
            remember: app.get_remember(),
            dark: app.get_dark(),
            chacha: app.get_chacha(),
            folder: app.get_folder().as_str().into(),
        };
        let _ = prefs.save(&path);
    }
    Ok(())
}

#[test]
fn preferences_round_trip() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("settings.json");
    for dark in [false, true] {
        let prefs = Preferences {
            remember: true,
            dark,
            chacha: !dark,
            folder: root.path().join("收件"),
        };
        prefs.save(&path)?;
        let saved: Preferences = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert!(saved.remember);
        assert_eq!(saved.dark, dark);
        assert_eq!(saved.chacha, !dark);
        assert_eq!(saved.folder, prefs.folder);
    }
    Ok(())
}

#[test]
fn legacy_settings_disable_history_by_default() {
    let settings: Preferences =
        serde_json::from_str(r#"{"dark":true,"chacha":false,"folder":"Downloads"}"#).unwrap();
    assert!(settings.dark && !settings.remember);
}
