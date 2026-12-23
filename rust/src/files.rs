use super::{App, fail, queue_view};
use anyhow::{Result, ensure};
use slint::{
    ComponentHandle,
    winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent},
};
use std::{cell::RefCell, path::PathBuf, rc::Rc, time::Duration};

pub type Queue = Rc<RefCell<Vec<PathBuf>>>;

fn merge(existing: &[PathBuf], items: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    let mut next = existing.to_vec();
    for path in items {
        ensure!(
            path.is_file(),
            "仅支持普通文件，请移除文件夹或不可读项目后重试"
        );
        if !next.contains(&path) {
            next.push(path)
        }
        ensure!(next.len() <= cipherdrop::MAX_FILES, "每批最多 100 个文件");
    }
    cipherdrop::validate(&next)?;
    Ok(next)
}

pub fn add(a: &App, queue: &Queue, items: Vec<PathBuf>) {
    let mut paths = queue.borrow_mut();
    match merge(&paths, items) {
        Ok(next) => {
            let added = next.len() - paths.len();
            queue_view(a, &next);
            *paths = next;
            a.set_reviewing(false);
            a.set_progress(0.);
            a.set_failed(false);
            a.set_status(if added == 0 {
                "文件已在队列中".into()
            } else {
                format!("已添加 {added} 个文件，请核对接收地址。").into()
            });
        }
        Err(e) => fail(a, &e.to_string()),
    }
}
fn enabled(a: &App) -> bool {
    a.get_page() == 0 && !a.get_busy() && !a.get_scanning()
}
pub fn install(a: &App, queue: Queue) {
    let weak = a.as_weak();
    // Windows emits one DroppedFile per path. Validate the whole group together.
    let group = Rc::new(RefCell::new(Vec::new()));
    let timer = slint::Timer::default();
    a.window().on_winit_window_event(move |_, event| {
        let Some(app) = weak.upgrade() else {
            return EventResult::Propagate;
        };
        match event {
            WindowEvent::HoveredFile(_) => app.set_hovering(enabled(&app)),
            WindowEvent::HoveredFileCancelled => app.set_hovering(false),
            WindowEvent::DroppedFile(path) => {
                app.set_hovering(false);
                if enabled(&app) {
                    group.borrow_mut().push(path.clone());
                    let items = group.clone();
                    let queue = queue.clone();
                    let w = weak.clone();
                    timer.start(
                        slint::TimerMode::SingleShot,
                        Duration::from_millis(45),
                        move || {
                            let items = items.take();
                            if let Some(a) = w.upgrade().filter(enabled) {
                                add(&a, &queue, items)
                            }
                        },
                    );
                }
            }
            _ => {}
        }
        EventResult::Propagate
    });
}

#[test]
fn merge_preserves_queue_and_rejects_directories() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let a = tmp.path().join("中文.txt");
    let b = tmp.path().join("two");
    std::fs::write(&a, "one")?;
    std::fs::write(&b, "two")?;
    let initial = vec![a.clone()];
    assert_eq!(
        merge(&initial, vec![a.clone(), b.clone(), b.clone()])?,
        vec![a, b.clone()]
    );
    assert!(merge(&initial, vec![b, tmp.path().into()]).is_err());
    assert_eq!(initial.len(), 1);
    Ok(())
}
