use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use openssl::{
    derive::Deriver,
    hash::MessageDigest,
    pkey::{Id, PKey, Private, Public},
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Signer, Verifier},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::TcpStream,
};

const CTX: &str = "hybrid-file-transfer/pair/v2";
pub struct Session {
    pub id: String,
    pub own: PKey<Private>,
    pub peer: PKey<Public>,
}
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    openssl::rand::rand_bytes(&mut b)?;
    Ok(b)
}
pub fn enc(b: impl AsRef<[u8]>) -> String {
    STANDARD.encode(b)
}
pub fn dec(s: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(s)?)
}
pub fn sign(k: &PKey<Private>, b: &[u8]) -> Result<Vec<u8>> {
    let mut s = Signer::new(MessageDigest::sha256(), k)?;
    s.set_rsa_padding(Padding::PKCS1_PSS)?;
    s.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
    Ok(s.sign_oneshot_to_vec(b)?)
}
pub fn verify(k: &PKey<Public>, b: &[u8], sig: &[u8]) -> Result<()> {
    let mut v = Verifier::new(MessageDigest::sha256(), k)?;
    v.set_rsa_padding(Padding::PKCS1_PSS)?;
    v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
    ensure!(v.verify_oneshot(sig, b)?, "签名无效");
    Ok(())
}
pub fn frame(w: &mut impl Write, b: &[u8]) -> Result<()> {
    w.write_all(&u32::try_from(b.len())?.to_be_bytes())?;
    w.write_all(b)?;
    Ok(())
}
pub fn read_frame(r: &mut impl Read, max: usize) -> Result<Vec<u8>> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let n = u32::from_be_bytes(len) as usize;
    ensure!((1..=max).contains(&n), "消息长度异常");
    let mut b = vec![0; n];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn field(v: &Value, key: &str, n: usize) -> Result<Vec<u8>> {
    let b = dec(v[key].as_str().context("缺少配对字段")?)?;
    ensure!(n == 0 || b.len() == n, "配对字段长度异常");
    Ok(b)
}
fn recv(s: &mut TcpStream, t: &str, keys: &[&str]) -> Result<Value> {
    let v: Value = serde_json::from_slice(&read_frame(s, 16384)?)?;
    ensure!(
        v["type"] == t
            && v.as_object().is_some_and(
                |o| o.len() == keys.len() + 1 && keys.iter().all(|k| o.contains_key(*k))
            ),
        "对方取消或配对消息无效"
    );
    Ok(v)
}
fn put(s: &mut TcpStream, v: &Value) -> Result<()> {
    frame(s, &serde_json::to_vec(v)?)
}
fn commit(context: &str, h: &Value, r: &Value, b: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(format!(
            "{context}/commit/{}",
            json!({"hello":h,"response":r})
        ))
        .chain_update(b)
        .finalize()
        .to_vec()
}
#[cfg(test)]
pub fn pair(
    s: TcpStream,
    sender: bool,
    approve: impl FnOnce(String) -> Result<()>,
) -> Result<Session> {
    negotiate(s, sender, None, |prompt| {
        approve(prompt.code)?;
        Ok(false)
    })
}
pub struct Prompt {
    pub code: String,
    pub fingerprint: Option<String>,
}
use crate::device::{DeviceMode, fingerprint};

fn proof_message(transcript: &str, role: &str, known: bool) -> Vec<u8> {
    format!("cipherdrop/identity/v3/{role}/{known}/{transcript}").into_bytes()
}
fn mutual_proof(
    s: &mut TcpStream,
    sender: bool,
    transcript: &str,
    own: &PKey<Private>,
    peer: &PKey<Public>,
    known: bool,
) -> Result<bool> {
    let (role, other) = if sender {
        ("sender", "receiver")
    } else {
        ("receiver", "sender")
    };
    let signature = sign(own, &proof_message(transcript, role, known))?;
    put(
        s,
        &json!({"type":"identity","known":known,"signature":enc(signature)}),
    )?;
    let proof = recv(s, "identity", &["known", "signature"])?;
    let remote = proof["known"].as_bool().context("无效的信任状态")?;
    verify(
        peer,
        &proof_message(transcript, other, remote),
        &field(&proof, "signature", 0)?,
    )?;
    Ok(known && remote)
}
pub fn negotiate(
    mut s: TcpStream,
    sender: bool,
    mode: Option<&DeviceMode>,
    approve: impl FnOnce(Prompt) -> Result<bool>,
) -> Result<Session> {
    let device = mode
        .map(|m| -> Result<_> {
            let d = m.store.load()?.context("请先创建设备身份")?;
            ensure!(d.id == m.local_id, "本机指纹已更改，请刷新设备页");
            if let Some(pin) = &m.expected {
                ensure!(d.trusted.contains(pin), "已撤销对该设备的信任")
            }
            Ok(d)
        })
        .transpose()?;
    let version = if device.is_some() { 3 } else { 2 };
    let context = if device.is_some() {
        "cipherdrop/pair/v3"
    } else {
        CTX
    };
    let own = match &device {
        Some(d) => d.key.clone(),
        None => PKey::from_rsa(Rsa::generate(2048)?)?,
    };
    let eph = PKey::generate_x25519()?;
    let mut local =
        json!({"ephemeral":enc(eph.raw_public_key()?),"key":enc(own.public_key_to_der()?)});
    let (hello, response, a, b) = if sender {
        local["type"] = json!("hello");
        local["version"] = json!(version);
        local["session"] = json!(enc(random::<16>()?));
        put(&mut s, &local)?;
        let mut r = recv(&mut s, "challenge", &["ephemeral", "key", "commitment"])?;
        let c = field(&r, "commitment", 32)?;
        r.as_object_mut().unwrap().remove("commitment");
        let a = random::<16>()?.to_vec();
        put(&mut s, &json!({"type":"sender_random","nonce":enc(&a)}))?;
        let b = field(&recv(&mut s, "receiver_random", &["nonce"])?, "nonce", 16)?;
        ensure!(c == commit(context, &local, &r, &b), "承诺校验失败");
        (local, r, a, b)
    } else {
        let h = recv(&mut s, "hello", &["ephemeral", "key", "session", "version"])?;
        ensure!(
            h["version"] == version,
            "两端模式不同，请同时选择临时模式或设备模式"
        );
        field(&h, "session", 16)?;
        local["type"] = json!("challenge");
        let b = random::<16>()?.to_vec();
        let mut challenge = local.clone();
        challenge["commitment"] = json!(enc(commit(context, &h, &local, &b)));
        put(&mut s, &challenge)?;
        let a = field(&recv(&mut s, "sender_random", &["nonce"])?, "nonce", 16)?;
        put(&mut s, &json!({"type":"receiver_random","nonce":enc(&b)}))?;
        (h, local, a, b)
    };
    let remote = if sender { &response } else { &hello };
    let peer = PKey::public_key_from_der(&field(remote, "key", 0)?)?;
    ensure!(peer.id() == Id::RSA && (2048..=4096).contains(&peer.bits()));
    let pk = PKey::public_key_from_raw_bytes(&field(remote, "ephemeral", 32)?, Id::X25519)?;
    let mut d = Deriver::new(&eph)?;
    d.set_peer(&pk)?;
    // serde_json's default map order matches Python sort_keys for the ASCII transcript.
    let transcript = format!(
        "{context}/transcript/{}",
        json!({"hello":hello,"response":response,"sender_random":enc(a),"receiver_random":enc(b)})
    );
    let mut secret = [0; 32];
    hkdf::Hkdf::<Sha256>::new(
        Some(&Sha256::digest(transcript.as_bytes())),
        &d.derive_to_vec()?,
    )
    .expand(format!("{context}/session").as_bytes(), &mut secret)
    .unwrap();
    let tag = |label: &str| {
        let mut m = Hmac::<Sha256>::new_from_slice(&secret).unwrap();
        m.update(label.as_bytes());
        m.finalize().into_bytes()
    };
    let check = |v: &Value, label: &str| -> Result<()> {
        ensure!(
            openssl::memcmp::eq(&field(v, "tag", 32)?, &tag(label)),
            "配对校验失败"
        );
        Ok(())
    };
    let number = tag("display")
        .iter()
        .fold(0u32, |n, &x| (n * 256 + x as u32) % 1_000_000);
    let code = format!("{number:06}");
    let mut save = false;
    let id = fingerprint(&peer)?;
    if let (Some(m), Some(d)) = (mode, &device) {
        if let Some(pin) = &m.expected {
            ensure!(pin == &id, "对方指纹与选定设备不符，已停止连接")
        }
        let known = d.trusted.contains(&id) && (!sender || m.expected.is_some());
        if !mutual_proof(&mut s, sender, &transcript, &own, &peer, known)? {
            save = approve(Prompt {
                code,
                fingerprint: Some(id.clone()),
            })?;
        }
        m.store.confirm(d, &id, false)?;
    } else {
        approve(Prompt {
            code,
            fingerprint: None,
        })?;
    }
    if sender {
        put(
            &mut s,
            &json!({"type":"sender_proof","tag":enc(tag("sender proof")),"signature":enc(sign(&own,transcript.as_bytes())?)}),
        )?;
        check(
            &recv(&mut s, "receiver_approved", &["tag"])?,
            "receiver approved",
        )?;
        put(
            &mut s,
            &json!({"type":"register_ready","tag":enc(tag("register ready"))}),
        )?;
        check(
            &recv(&mut s, "receiver_confirmed", &["tag"])?,
            "receiver confirmed",
        )?;
    } else {
        let proof = recv(&mut s, "sender_proof", &["tag", "signature"])?;
        check(&proof, "sender proof")?;
        verify(
            &peer,
            transcript.as_bytes(),
            &field(&proof, "signature", 0)?,
        )?;
        put(
            &mut s,
            &json!({"type":"receiver_approved","tag":enc(tag("receiver approved"))}),
        )?;
        check(&recv(&mut s, "register_ready", &["tag"])?, "register ready")?;
        put(
            &mut s,
            &json!({"type":"receiver_confirmed","tag":enc(tag("receiver confirmed"))}),
        )?;
    }
    if let (Some(m), Some(d)) = (mode, &device) {
        m.store.confirm(d, &id, save)?;
    }
    Ok(Session {
        id: hex::encode(&tag("transfer session")[..16]),
        own,
        peer,
    })
}
