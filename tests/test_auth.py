import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import auth  # noqa: E402


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def cbor(value):
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _head(3, len(raw)) + raw
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())
    raise TypeError(value)


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    return bytes([(major << 5) | 25]) + struct.pack(">H", value)


def der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def test_credentials_seed_update_and_session(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "DATA_DIR", tmp_path)
    monkeypatch.setattr(auth, "AUTH_FILE", tmp_path / "auth.json")
    monkeypatch.setattr(auth, "AUTH_RAW", "anyaer:initial-pass")
    assert auth.auth_enabled()
    assert auth.verify_credentials("anyaer", "initial-pass")
    assert not auth.verify_credentials("anyaer", "wrong")
    ok, _ = auth.update_credentials("newuser", "initial-pass", "new-password-1")
    assert ok
    assert not auth.verify_credentials("anyaer", "initial-pass")
    assert auth.verify_credentials("newuser", "new-password-1")
    stored = json.loads((tmp_path / "auth.json").read_text())
    assert "new-password-1" not in json.dumps(stored)
    token = auth.create_session()
    assert auth.verify_bearer(f"Bearer {token}")
    auth.revoke_session(f"Bearer {token}")
    assert not auth.verify_bearer(f"Bearer {token}")


def test_passkey_register_and_login_es256(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "DATA_DIR", tmp_path)
    monkeypatch.setattr(auth, "AUTH_FILE", tmp_path / "auth.json")
    monkeypatch.setattr(auth, "AUTH_RAW", "anyaer:initial-pass")
    host = "sleeve.suuis.com"
    private = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCD
    public = auth._ec_mul(private, (auth._GX, auth._GY))
    cred_id = b"test-credential-id"
    cose = {1: 2, 3: -7, -1: 1, -2: public[0].to_bytes(32, "big"), -3: public[1].to_bytes(32, "big")}
    auth_data = (
        hashlib.sha256(host.encode()).digest() + bytes([0x45]) + struct.pack(">I", 1)
        + b"\x00" * 16 + struct.pack(">H", len(cred_id)) + cred_id + cbor(cose)
    )
    options = auth.registration_options(host)
    client = json.dumps({"type": "webauthn.create", "challenge": options["challenge"],
                         "origin": f"https://{host}"}).encode()
    attestation = cbor({"fmt": "none", "attStmt": {}, "authData": auth_data})
    credential = {"id": b64u(cred_id), "response": {
        "clientDataJSON": b64u(client), "attestationObject": b64u(attestation)}}
    ok, error = auth.register_passkey(host, "测试密钥", credential)
    assert ok, error
    assert auth.settings_payload()["passkeys"][0]["name"] == "测试密钥"

    options = auth.login_options(host)
    client = json.dumps({"type": "webauthn.get", "challenge": options["challenge"],
                         "origin": f"https://{host}"}).encode()
    login_auth = hashlib.sha256(host.encode()).digest() + bytes([0x05]) + struct.pack(">I", 2)
    message = login_auth + hashlib.sha256(client).digest()
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    k = 0xFEDCBA0987654321FEDCBA0987654321FEDCBA0987654321FEDCBA0987654321
    r = auth._ec_mul(k, (auth._GX, auth._GY))[0] % auth._N
    s = pow(k, -1, auth._N) * (z + r * private) % auth._N
    signature = b"\x30" + bytes([len(der_int(r)) + len(der_int(s))]) + der_int(r) + der_int(s)
    credential = {"id": b64u(cred_id), "response": {
        "clientDataJSON": b64u(client), "authenticatorData": b64u(login_auth),
        "signature": b64u(signature)}}
    ok, error = auth.verify_passkey_login(host, credential)
    assert ok, error
    # challenge 一次性：重放必须失败
    ok, _ = auth.verify_passkey_login(host, credential)
    assert not ok
