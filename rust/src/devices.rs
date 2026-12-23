use super::{App, Preferences, model};
use anyhow::{Context, Result};
use cipherdrop::device::{Device, DeviceMode, Store};
use slint::{ComponentHandle, Model};

fn store() -> Result<Store> {
    let path = Preferences::path().context("无法定位用户目录")?;
    Ok(Store::new(path.parent().unwrap().to_owned()))
}
fn show(a: &App, result: Result<Option<Device>>) {
    a.set_device_note("".into());
    match result {
        Ok(Some(d)) => {
            if !d.trusted.iter().any(|id| id == a.get_pin().as_str()) {
                a.set_pin("".into());
            }
            a.set_local_id(d.id.into());
            a.set_trusted(model(d.trusted));
        }
        Ok(None) => {
            a.set_local_id("".into());
            a.set_trusted(model(vec![]));
            a.set_pin("".into());
            a.set_persistent(false);
        }
        Err(e) => {
            a.set_device_note(format!("{e:#}").into());
        }
    }
}
pub fn refresh(a: &App) {
    show(a, store().and_then(|s| s.load()));
}
pub fn mode(a: &App) -> Result<Option<DeviceMode>> {
    if !a.get_persistent() {
        return Ok(None);
    }
    anyhow::ensure!(!a.get_local_id().is_empty(), "请先在设备页创建本机身份");
    let pin = a.get_pin();
    Ok(Some(DeviceMode {
        store: store()?,
        local_id: a.get_local_id().to_string(),
        expected: if a.get_sending() && !pin.is_empty() {
            Some(pin.to_string())
        } else {
            None
        },
    }))
}
pub fn install(a: &App) {
    a.on_pretty_id(|id, short| {
        if id.len() != 64 || !id.is_ascii() {
            return id;
        }
        if short {
            format!("{} … {}", &id[..8], &id[56..]).into()
        } else {
            format!(
                "{}  {}  {}  {}\n{}  {}  {}  {}",
                &id[..8],
                &id[8..16],
                &id[16..24],
                &id[24..32],
                &id[32..40],
                &id[40..48],
                &id[48..56],
                &id[56..]
            )
            .into()
        }
    });
    refresh(a);
    let weak = a.as_weak();
    a.on_refresh_devices(move || refresh(&weak.unwrap()));
    let weak = a.as_weak();
    a.on_generate(move || {
        let a = weak.unwrap();
        let id = a.get_local_id();
        a.set_generating(true);
        let w = a.as_weak();
        std::thread::spawn(move || {
            let result = store().and_then(|s| s.generate((!id.is_empty()).then_some(id.as_str())));
            let _ = w.upgrade_in_event_loop(move |a| {
                a.set_generating(false);
                if result.is_ok() {
                    a.set_persistent(true);
                    a.set_pin("".into());
                }
                show(&a, result.map(Some));
            });
        });
    });
    let weak = a.as_weak();
    a.on_forget(move |index| {
        let a = weak.unwrap();
        if let Some(id) = a.get_trusted().row_data(index as usize) {
            show(&a, store().and_then(|s| s.forget(id.as_str())).map(Some));
        }
    });
    let weak = a.as_weak();
    a.on_select_peer(move |index| {
        let a = weak.unwrap();
        if let Some(id) = a.get_trusted().row_data(index as usize) {
            a.set_pin(id);
            a.set_persistent(true);
            a.set_page(0);
            a.set_reviewing(false);
            a.set_status("已固定接收设备指纹，请输入地址或搜索设备。".into());
            a.set_failed(false);
            a.set_progress(0.);
        }
    });
}
