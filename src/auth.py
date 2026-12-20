"""账户设置与通行密钥（WebAuthn）登录。

只用标准库：密码 PBKDF2-HMAC-SHA256 哈希落盘；通行密钥支持 ES256 / RS256，
ECDSA P-256 验签为纯 Python 实现。账户、通行密钥与会话（哈希）持久化到
数据目录 auth.json（0600，原子替换）。SLEEVE_AUTH 仅作首次初始化的初始凭据，
一旦 auth.json 存在，页面设置即为权威，改密后旧环境变量口令不再生效。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from config import AUTH_RAW, AUTH_TTL

DATA_DIR = Path(os.environ.get("SLEEVE_DATA_DIR") or os.environ.get("SLEEVE_CACHE_DIR") or (Path(tempfile.gettempdir()) / "sleeve-cache"))
AUTH_FILE = DATA_DIR / "auth.json"
RP_ID_ENV = os.environ.get("SLEEVE_RP_ID", "").strip()
ORIGIN_ENV = os.environ.get("SLEEVE_ORIGIN", "").strip().rstrip("/")
_LOCK = threading.Lock()
_CHALLENGES: dict[str, dict[str, Any]] = {}
_PBKDF2_ROUNDS = 600_000


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    text = str(text or "").strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _hash_password(password: str, salt: bytes | None = None) -> dict[str, Any]:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ROUNDS)
    return {"algo": "pbkdf2_sha256", "rounds": _PBKDF2_ROUNDS, "salt": _b64u(salt), "hash": _b64u(digest)}


def _verify_password(password: str, stored: dict[str, Any]) -> bool:
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), _b64u_decode(stored["salt"]), int(stored.get("rounds") or _PBKDF2_ROUNDS)
        )
        return hmac.compare_digest(_b64u(digest), str(stored.get("hash") or ""))
    except Exception:
        return False


def _empty_store() -> dict[str, Any]:
    return {"username": "", "password": None, "passkeys": [], "sessions": []}


def _load() -> dict[str, Any]:
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            store = _empty_store()
            store.update({k: data.get(k, store[k]) for k in store})
            return store
    except (OSError, ValueError):
        pass
    store = _empty_store()
    if AUTH_RAW and ":" in AUTH_RAW:
        username, password = AUTH_RAW.split(":", 1)
        if username.strip() and password:
            store["username"] = username.strip()
            store["password"] = _hash_password(password)
            _save(store)
    return store


def _save(store: dict[str, Any]) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass
    tmp = AUTH_FILE.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_text(json.dumps(store, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    tmp.replace(AUTH_FILE)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


def auth_enabled() -> bool:
    with _LOCK:
        store = _load()
    return bool(store.get("username") and store.get("password"))


def current_username() -> str:
    with _LOCK:
        return str(_load().get("username") or "")


def verify_credentials(username: str, password: str) -> bool:
    with _LOCK:
        store = _load()
    if not store.get("username") or not store.get("password"):
        return False
    user_ok = hmac.compare_digest(str(username or "").strip(), str(store["username"]))
    pass_ok = _verify_password(str(password or ""), store["password"])
    return user_ok and pass_ok


def verify_basic_header(header: str) -> bool:
    text = str(header or "").strip()
    if not text.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(text[6:].strip()).decode("utf-8")
    except Exception:
        return False
    if ":" not in decoded:
        return False
    username, password = decoded.split(":", 1)
    return verify_credentials(username, password)


def _session_ttl() -> int:
    return AUTH_TTL if AUTH_TTL and AUTH_TTL > 0 else 30 * 24 * 3600


def create_session() -> str:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with _LOCK:
        store = _load()
        now = int(time.time())
        store["sessions"] = [s for s in store.get("sessions", []) if int(s.get("expires_at") or 0) > now][-19:]
        store["sessions"].append({"hash": digest, "created_at": now, "expires_at": now + _session_ttl()})
        _save(store)
    return token


def verify_bearer(header: str) -> bool:
    text = str(header or "").strip()
    if not text.lower().startswith("bearer "):
        return False
    digest = hashlib.sha256(text[7:].strip().encode()).hexdigest()
    now = int(time.time())
    with _LOCK:
        store = _load()
    return any(hmac.compare_digest(str(s.get("hash") or ""), digest) and int(s.get("expires_at") or 0) > now for s in store.get("sessions", []))


def revoke_session(header: str) -> None:
    text = str(header or "").strip()
    if not text.lower().startswith("bearer "):
        return
    digest = hashlib.sha256(text[7:].strip().encode()).hexdigest()
    with _LOCK:
        store = _load()
        store["sessions"] = [s for s in store.get("sessions", []) if s.get("hash") != digest]
        _save(store)


def update_credentials(username: str, current_password: str, new_password: str, keep_bearer: str = "") -> tuple[bool, str]:
    username = str(username or "").strip()
    if not username or ":" in username or len(username) > 64:
        return False, "用户名不能为空、不能含冒号且不超过 64 字符"
    if new_password and len(new_password) < 8:
        return False, "新密码至少 8 位"
    with _LOCK:
        store = _load()
        if store.get("username") and store.get("password"):
            if not _verify_password(str(current_password or ""), store["password"]):
                return False, "当前密码错误"
        elif not new_password:
            return False, "首次设置必须填写新密码"
        store["username"] = username
        if new_password:
            store["password"] = _hash_password(new_password)
        keep = hashlib.sha256(keep_bearer[7:].strip().encode()).hexdigest() if keep_bearer.lower().startswith("bearer ") else ""
        store["sessions"] = [s for s in store.get("sessions", []) if keep and s.get("hash") == keep]
        _save(store)
    return True, ""


def settings_payload() -> dict[str, Any]:
    with _LOCK:
        store = _load()
    return {
        "ok": True,
        "auth": bool(store.get("username")),
        "username": store.get("username") or "",
        "passkeys": [
            {"id": p.get("id"), "name": p.get("name") or "通行密钥", "created_at": p.get("created_at"), "last_used_at": p.get("last_used_at")}
            for p in store.get("passkeys", [])
        ],
    }


# ---------------------------------------------------------------- WebAuthn

def rp_id_for_host(host: str) -> str:
    if RP_ID_ENV:
        return RP_ID_ENV
    hostname = str(host or "").split(":")[0].strip().lower()
    return hostname or "localhost"


def _new_challenge(kind: str) -> str:
    challenge = _b64u(secrets.token_bytes(32))
    now = time.time()
    for key in [k for k, v in _CHALLENGES.items() if v["expires"] < now]:
        _CHALLENGES.pop(key, None)
    _CHALLENGES[challenge] = {"kind": kind, "expires": now + 300}
    return challenge


def _consume_challenge(challenge: str, kind: str) -> bool:
    item = _CHALLENGES.pop(str(challenge or ""), None)
    return bool(item and item.get("kind") == kind and item.get("expires", 0) > time.time())


def registration_options(host: str) -> dict[str, Any]:
    with _LOCK:
        store = _load()
    username = str(store.get("username") or "sleeve")
    return {
        "challenge": _new_challenge("register"),
        "rp": {"id": rp_id_for_host(host), "name": "Sleeve"},
        "user": {"id": _b64u(hashlib.sha256(username.encode()).digest()), "name": username, "displayName": username},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
        "timeout": 120000,
        "attestation": "none",
        "authenticatorSelection": {"residentKey": "preferred", "requireResidentKey": False, "userVerification": "preferred"},
        "extensions": {"credProps": True},
        "hints": ["client-device", "hybrid", "security-key"],
        "excludeCredentials": [{"type": "public-key", "id": p["id"]} for p in store.get("passkeys", [])],
    }


def login_options(host: str) -> dict[str, Any]:
    with _LOCK:
        store = _load()
    return {
        "challenge": _new_challenge("login"),
        "rpId": rp_id_for_host(host),
        "timeout": 120000,
        "userVerification": "preferred",
        "allowCredentials": [{"type": "public-key", "id": p["id"]} for p in store.get("passkeys", [])],
    }


def _cbor_decode(data: bytes, pos: int = 0) -> tuple[Any, int]:
    if pos >= len(data):
        raise ValueError("cbor truncated")
    initial = data[pos]
    pos += 1
    major, minor = initial >> 5, initial & 31
    if minor < 24:
        value = minor
    elif minor == 24:
        value = data[pos]
        pos += 1
    elif minor == 25:
        value = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    elif minor == 26:
        value = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
    elif minor == 27:
        value = struct.unpack(">Q", data[pos:pos + 8])[0]
        pos += 8
    else:
        raise ValueError("cbor indefinite/float unsupported")
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major == 2:
        return data[pos:pos + value], pos + value
    if major == 3:
        return data[pos:pos + value].decode("utf-8"), pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = _cbor_decode(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(value):
            key, pos = _cbor_decode(data, pos)
            item, pos = _cbor_decode(data, pos)
            mapping[key] = item
        return mapping, pos
    if major == 7:
        return {20: False, 21: True, 22: None}.get(minor, value), pos
    raise ValueError("cbor major unsupported")


def _parse_auth_data(data: bytes) -> dict[str, Any]:
    if len(data) < 37:
        raise ValueError("authenticatorData too short")
    result: dict[str, Any] = {
        "rp_id_hash": data[:32],
        "flags": data[32],
        "sign_count": struct.unpack(">I", data[33:37])[0],
    }
    pos = 37
    if result["flags"] & 0x40:  # attested credential data
        if len(data) < pos + 18:
            raise ValueError("attested data truncated")
        result["aaguid"] = data[pos:pos + 16]
        pos += 16
        cred_len = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        result["credential_id"] = data[pos:pos + cred_len]
        pos += cred_len
        cose_key, pos = _cbor_decode(data, pos)
        result["cose_key"] = cose_key
    return result


def _check_client_data(raw: bytes, expected_type: str, kind: str, host: str) -> None:
    client = json.loads(raw.decode("utf-8"))
    if client.get("type") != expected_type:
        raise ValueError("clientData type mismatch")
    if not _consume_challenge(str(client.get("challenge") or ""), kind):
        raise ValueError("challenge invalid or expired")
    origin = str(client.get("origin") or "")
    if ORIGIN_ENV:
        if origin != ORIGIN_ENV:
            raise ValueError("origin mismatch")
    else:
        from urllib.parse import urlparse
        origin_host = (urlparse(origin).hostname or "").lower()
        rp_id = rp_id_for_host(host)
        if origin_host != rp_id and not origin_host.endswith("." + rp_id):
            raise ValueError("origin host mismatch")


def _check_rp(auth: dict[str, Any], host: str) -> None:
    expected = hashlib.sha256(rp_id_for_host(host).encode()).digest()
    if not hmac.compare_digest(auth["rp_id_hash"], expected):
        raise ValueError("rpId hash mismatch")
    if not (auth["flags"] & 0x01):
        raise ValueError("user presence missing")


# P-256 ECDSA verification (pure Python)
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _ec_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + _A) * pow(2 * y1, -1, _P) % _P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (slope * slope - x1 - x2) % _P
    return x3, (slope * (x1 - x3) - y1) % _P


def _ec_mul(k: int, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def _verify_es256(public: dict[str, Any], signature: bytes, message: bytes) -> bool:
    try:
        x = int.from_bytes(_b64u_decode(public["x"]), "big")
        y = int.from_bytes(_b64u_decode(public["y"]), "big")
        if (y * y - (x * x * x + _A * x + _B)) % _P != 0:
            return False
        # DER ECDSA signature
        if len(signature) < 8 or signature[0] != 0x30:
            return False
        pos = 2
        if signature[1] & 0x80:
            pos += signature[1] & 0x7F
        if signature[pos] != 0x02:
            return False
        r_len = signature[pos + 1]
        r = int.from_bytes(signature[pos + 2:pos + 2 + r_len], "big")
        pos += 2 + r_len
        if signature[pos] != 0x02:
            return False
        s_len = signature[pos + 1]
        s = int.from_bytes(signature[pos + 2:pos + 2 + s_len], "big")
        if not (1 <= r < _N and 1 <= s < _N):
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, _N)
        point = _ec_add(_ec_mul(z * w % _N, (_GX, _GY)), _ec_mul(r * w % _N, (x, y)))
        return point is not None and point[0] % _N == r
    except Exception:
        return False


def _verify_rs256(public: dict[str, Any], signature: bytes, message: bytes) -> bool:
    try:
        n = int.from_bytes(_b64u_decode(public["n"]), "big")
        e = int.from_bytes(_b64u_decode(public["e"]), "big")
        key_len = (n.bit_length() + 7) // 8
        if len(signature) != key_len:
            return False
        encoded = pow(int.from_bytes(signature, "big"), e, n).to_bytes(key_len, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
        expected = b"\x00\x01" + b"\xff" * (key_len - len(digest_info) - 3) + b"\x00" + digest_info
        return hmac.compare_digest(encoded, expected)
    except Exception:
        return False


def _verify_signature(public: dict[str, Any], signature: bytes, message: bytes) -> bool:
    alg = public.get("alg")
    if alg == -7:
        return _verify_es256(public, signature, message)
    if alg == -257:
        return _verify_rs256(public, signature, message)
    return False


def _public_from_cose(cose: dict[Any, Any]) -> dict[str, Any]:
    alg = cose.get(3)
    kty = cose.get(1)
    if kty == 2 and alg == -7:  # EC2 P-256
        return {"alg": -7, "x": _b64u(cose[-2]), "y": _b64u(cose[-3])}
    if kty == 3 and alg == -257:  # RSA
        return {"alg": -257, "n": _b64u(cose[-1]), "e": _b64u(cose[-2])}
    raise ValueError("unsupported passkey algorithm (need ES256 or RS256)")


def register_passkey(host: str, name: str, credential: dict[str, Any]) -> tuple[bool, str]:
    try:
        response = credential.get("response") or {}
        client_raw = _b64u_decode(response.get("clientDataJSON") or "")
        attestation, _ = _cbor_decode(_b64u_decode(response.get("attestationObject") or ""))
        auth_raw = attestation["authData"]
        _check_client_data(client_raw, "webauthn.create", "register", host)
        auth = _parse_auth_data(auth_raw)
        _check_rp(auth, host)
        fmt = attestation.get("fmt")
        if fmt == "packed":
            statement = attestation.get("attStmt") or {}
            if not statement.get("x5c"):
                public_tmp = _public_from_cose(auth["cose_key"])
                message = auth_raw + hashlib.sha256(client_raw).digest()
                if not _verify_signature(public_tmp, statement.get("sig") or b"", message):
                    raise ValueError("packed attestation signature invalid")
        elif fmt != "none":
            raise ValueError(f"unsupported attestation format: {fmt}")
        cred_id = _b64u(auth["credential_id"])
        if credential.get("id") and credential["id"] != cred_id:
            raise ValueError("credential id mismatch")
        public = _public_from_cose(auth["cose_key"])
        with _LOCK:
            store = _load()
            if any(p.get("id") == cred_id for p in store.get("passkeys", [])):
                return False, "该通行密钥已注册"
            store.setdefault("passkeys", []).append({
                "id": cred_id,
                "name": (str(name or "").strip() or "通行密钥")[:64],
                "public": public,
                "sign_count": auth["sign_count"],
                "created_at": int(time.time()),
                "last_used_at": None,
            })
            _save(store)
        return True, ""
    except Exception as exc:
        return False, f"通行密钥注册失败：{exc}"


def verify_passkey_login(host: str, credential: dict[str, Any]) -> tuple[bool, str]:
    try:
        response = credential.get("response") or {}
        client_raw = _b64u_decode(response.get("clientDataJSON") or "")
        auth_raw = _b64u_decode(response.get("authenticatorData") or "")
        signature = _b64u_decode(response.get("signature") or "")
        _check_client_data(client_raw, "webauthn.get", "login", host)
        auth = _parse_auth_data(auth_raw)
        _check_rp(auth, host)
        cred_id = str(credential.get("id") or "")
        with _LOCK:
            store = _load()
            entry = next((p for p in store.get("passkeys", []) if p.get("id") == cred_id), None)
            if not entry:
                return False, "通行密钥未注册"
            message = auth_raw + hashlib.sha256(client_raw).digest()
            if not _verify_signature(entry["public"], signature, message):
                return False, "通行密钥签名验证失败"
            if auth["sign_count"] and entry.get("sign_count") and auth["sign_count"] <= int(entry["sign_count"]):
                return False, "通行密钥计数异常"
            entry["sign_count"] = auth["sign_count"]
            entry["last_used_at"] = int(time.time())
            _save(store)
        return True, ""
    except Exception as exc:
        return False, f"通行密钥登录失败：{exc}"


def delete_passkey(cred_id: str, current_password: str) -> tuple[bool, str]:
    with _LOCK:
        store = _load()
        if store.get("password") and not _verify_password(str(current_password or ""), store["password"]):
            return False, "当前密码错误"
        before = len(store.get("passkeys", []))
        store["passkeys"] = [p for p in store.get("passkeys", []) if p.get("id") != cred_id]
        if len(store["passkeys"]) == before:
            return False, "通行密钥不存在"
        _save(store)
    return True, ""
