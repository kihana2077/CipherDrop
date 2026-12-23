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
fn commit(h: &Value, r: &Value, b: &[u8]) -> Vec<u8> {
    Sha256::new()
        .chain_update(format!("{CTX}/commit/{}", json!({"hello":h,"response":r})))
        .chain_update(b)
        .finalize()
        .to_vec()
}
pub fn pair(
    mut s: TcpStream,
    sender: bool,
    approve: impl FnOnce(String) -> Result<()>,
) -> Result<Session> {
    let own = PKey::from_rsa(Rsa::generate(2048)?)?;
    let eph = PKey::generate_x25519()?;
    let mut local =
        json!({"ephemeral":enc(eph.raw_public_key()?),"key":enc(own.public_key_to_der()?)});
    let (hello, response, a, b) = if sender {
        local["type"] = json!("hello");
        local["version"] = json!(2);
        local["session"] = json!(enc(random::<16>()?));
        put(&mut s, &local)?;
        let mut r = recv(&mut s, "challenge", &["ephemeral", "key", "commitment"])?;
        let c = field(&r, "commitment", 32)?;
        r.as_object_mut().unwrap().remove("commitment");
        let a = random::<16>()?.to_vec();
        put(&mut s, &json!({"type":"sender_random","nonce":enc(&a)}))?;
        let b = field(&recv(&mut s, "receiver_random", &["nonce"])?, "nonce", 16)?;
        ensure!(c == commit(&local, &r, &b), "承诺校验失败");
        (local, r, a, b)
    } else {
        let h = recv(&mut s, "hello", &["ephemeral", "key", "session", "version"])?;
        ensure!(h["version"] == 2);
        field(&h, "session", 16)?;
        local["type"] = json!("challenge");
        let b = random::<16>()?.to_vec();
        let mut challenge = local.clone();
        challenge["commitment"] = json!(enc(commit(&h, &local, &b)));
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
        "{CTX}/transcript/{}",
        json!({"hello":hello,"response":response,"sender_random":enc(a),"receiver_random":enc(b)})
    );
    let mut secret = [0; 32];
    hkdf::Hkdf::<Sha256>::new(
        Some(&Sha256::digest(transcript.as_bytes())),
        &d.derive_to_vec()?,
    )
    .expand(format!("{CTX}/session").as_bytes(), &mut secret)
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
    if sender {
        approve(code)?;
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
        // Both sides must see the code before waiting for sender approval.
        approve(code)?;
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
    Ok(Session {
        id: hex::encode(&tag("transfer session")[..16]),
        own,
        peer,
    })
}
