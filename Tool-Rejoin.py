#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

C = "\033[96m"
G = "\033[92m"
Y = "\033[93m"
R = "\033[91m"
M = "\033[95m"
W = "\033[97m"
B = "\033[1m"
X = "\033[0m"
BANNER = r"""
__ __|  __ \     \  __ __|    __ \   ____| \ \     /
   |    |   |   _ \    |      |   |  __|    \ \   /
   |    |   |  ___ \   |      |   |  |       \ \ /
  _|   ____/ _/    _\ _|     ____/  _____|    \_/
"""
GAME_NAMES: dict[str, str] = {
    "2753915549": "Blox Fruits",
    "4520749081": "King Legacy",
}
TOOL_CREATED_DATE = "02/12/2026"
DISCORD_INVITE = "https://discord.gg/EPdydDbCxa"
DISCORD_GUILD_ID = "1566609534108041248"
DISCORD_BOT_TOKEN = "MTU2NjYxMDYyNjkzODE0MjkyNg.GkEvcj.E8-xA9WKYuMhCwa0kCBVExL7x_eMP-RH3ZPxH0"
DISCORD_RECHECK_SECONDS = 180
DISCORD_DM_EXPIRE_SECONDS = 60
DISCORD_USERNAME_COOLDOWN_SECONDS = 15
ACCOUNT_PROTECT_REJOIN_DELAY = 60
ACCOUNT_PROTECT_CYCLE_INTERVAL = 300
BACKUP_B64_LAYERS = 5
BACKUP_B64_PREFIX = "RVB64:"
DEFAULT_CONFIG: dict[str, Any] = {
    "game_id": "4520749081",
    "package_prefix": "zam.delta",
    "packages_to_monitor": [],
    "check_delay": 12,
    "cooldown_seconds": 8,
    "tab_open_delay": 3,
    "webhook_url": "",
    "webhook_enabled": False,
    "webhook_interval": 300,
    "account_protect_enabled": False,
    "auto_arrange_tabs": True,
    "resource_limit": {
        "enabled": False,
        "ram_mb": 0,
        "cpu_cores": 0,
    },
    "language": "vi",
    "setup_checked": False,
    "discord_username": "",
    "discord_user_id": "",
    "discord_verified": False,
    "discord_verified_at": "",
    "discord_last_check": 0,
    "tdat_api_key": "",
    "relay_url": "http://tdat-rejoin.x10.mx/relay.php",
    "package_accounts": {},
    "package_scripts": {},
    "game_name_cache": {},
}

_HUB_CONNECTED: bool = False


def _is_auth_rejection(status_code: int, data: dict[str, Any]) -> bool:
    if status_code in (401, 403):
        return True
    err = str(data.get("error") or data.get("message") or "").lower()
    return any(k in err for k in ("invalid api key", "unauthorized", "invalid key", "api key not found"))


def tr(cfg: dict[str, Any] | None, vi_text: str, en_text: str) -> str:
    if isinstance(cfg, dict) and str(cfg.get("language", "vi")).lower() == "en":
        return en_text
    return vi_text


def choose_data_dir() -> Path:
    candidates = [
        Path(__file__).resolve().parent,
        Path.home() / ".config" / "rejoinvip",
    ]
    for folder in candidates:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            test = folder / ".write_test"
            test.write_text("ok", encoding="utf-8")
            test.unlink(missing_ok=True)
            return folder
        except OSError:
            continue
    return Path.cwd()


DATA_DIR = choose_data_dir()
CONFIG_PATH = DATA_DIR / "rejoinvip_config.json"
BACKUP_CONFIG_PATH = DATA_DIR / "rejoinvip_config.bak"
EXPORT_TXT_PATH = DATA_DIR / "rejoinvip_config.txt"
LOG_PATH = DATA_DIR / "rejoinvip.log"
AUTOEXEC_DIR = DATA_DIR / "autoexec"
KEYSTORE_PATH = DATA_DIR / ".rejoinvip_vault.key"


def _device_entropy() -> bytes:
    parts: list[str] = [
        "REJOINVIP",
        str(Path.home()),
        str(DATA_DIR.resolve()),
        os.environ.get("USER", ""),
        os.environ.get("LOGNAME", ""),
        os.environ.get("ANDROID_DATA", ""),
    ]
    for prop in ("ro.serialno", "ro.boot.serialno", "ro.build.fingerprint"):
        try:
            p = Path("/system/build.prop")
            if p.exists():
                for line_ in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line_.startswith(prop + "="):
                        parts.append(line_.split("=", 1)[1].strip())
                        break
        except OSError:
            pass
    return "|".join(parts).encode("utf-8")


def _safe_chmod(target: Path, mode: int = 0o600) -> None:
    try:
        os.chmod(target, mode)
    except OSError:
        pass


def _get_or_create_master_key() -> bytes:
    if KEYSTORE_PATH.exists():
        try:
            raw = KEYSTORE_PATH.read_bytes()
            if len(raw) >= 32:
                return raw[:32]
        except OSError:
            pass
    random_seed = os.urandom(32)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        random_seed + _device_entropy(),
        b"REJOINVIP_COOKIE_VAULT_V46",
        250_000,
        dklen=32,
    )
    try:
        KEYSTORE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = KEYSTORE_PATH.with_suffix(".tmp")
        tmp.write_bytes(derived)
        _safe_chmod(tmp, 0o600)
        try:
            tmp.replace(KEYSTORE_PATH)
        except OSError:
            KEYSTORE_PATH.write_bytes(derived)
            tmp.unlink(missing_ok=True)
        _safe_chmod(KEYSTORE_PATH, 0o600)
    except OSError:
        pass
    return derived


def _derive_subkeys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    enc_key = hashlib.pbkdf2_hmac(
        "sha256",
        master_key,
        b"ENC|" + salt + b"|" + _device_entropy(),
        100_000,
        dklen=32,
    )
    mac_key = hashlib.pbkdf2_hmac(
        "sha256",
        master_key,
        b"MAC|" + salt + b"|" + _device_entropy(),
        100_000,
        dklen=32,
    )
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_cookie_secret(plaintext_cookie: str) -> str:
    clean = _extract_roblosecurity(plaintext_cookie)
    if not clean:
        return ""
    if is_encrypted_cookie(plaintext_cookie):
        return plaintext_cookie.strip()
    master = _get_or_create_master_key()
    salt = os.urandom(16)
    nonce = os.urandom(16)
    enc_key, mac_key = _derive_subkeys(master, salt)
    data = clean.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream))
    header = b"RV46"
    payload = header + salt + nonce + ciphertext
    tag = hmac.new(mac_key, payload, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(payload + tag).decode("ascii")
    return f"ENC1:{token}"


def is_encrypted_cookie(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return value.strip().startswith("ENC1:")


def decrypt_cookie_secret(stored_value: Any) -> str:
    if not isinstance(stored_value, str):
        return ""
    s = stored_value.strip()
    if not s:
        return ""
    if not s.startswith("ENC1:"):
        return _extract_roblosecurity(s)
    encoded = s[5:].strip()
    try:
        raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except Exception:
        return ""
    if len(raw) < 69:
        return ""
    header = raw[:4]
    if header != b"RV46":
        return ""
    salt = raw[4:20]
    nonce = raw[20:36]
    tag = raw[-32:]
    payload = raw[:-32]
    ciphertext = raw[36:-32]
    master = _get_or_create_master_key()
    enc_key, mac_key = _derive_subkeys(master, salt)
    expected_tag = hmac.new(mac_key, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        return ""
    stream = _keystream(enc_key, nonce, len(ciphertext))
    plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream))
    try:
        return _extract_roblosecurity(plaintext_bytes.decode("utf-8"))
    except UnicodeDecodeError:
        return ""


def _strip_server_and_source_info(cfg: dict[str, Any]) -> dict[str, Any]:
    cleaned = json.loads(json.dumps(cfg, ensure_ascii=False))
    for k in ("tdat_api_key", "relay_url", "_saved_at", "source_file"):
        cleaned.pop(k, None)
    pkg_accounts = cleaned.get("package_accounts")
    if isinstance(pkg_accounts, dict):
        for acc in pkg_accounts.values():
            if isinstance(acc, dict):
                acc.pop("source_file", None)
    return cleaned


def encode_multilayer_base64(text: str, layers: int = BACKUP_B64_LAYERS) -> str:
    blob = (text or "").encode("utf-8")
    for _ in range(max(1, layers)):
        blob = base64.b64encode(blob)
    return BACKUP_B64_PREFIX + blob.decode("ascii")


def decode_multilayer_base64(raw_text: str) -> str | None:
    s = (raw_text or "").strip()
    if not s:
        return None
    if s.startswith(BACKUP_B64_PREFIX):
        s = s[len(BACKUP_B64_PREFIX):].strip()
    compact = "".join(s.split())
    if not compact:
        return None
    for _ in range(max(1, BACKUP_B64_LAYERS * 2)):
        try:
            padded = compact + ("=" * ((4 - len(compact) % 4) % 4))
            decoded_bytes = base64.b64decode(padded.encode("ascii"), validate=False)
            decoded_str = decoded_bytes.decode("utf-8")
            compact = "".join(decoded_str.strip().split())
            try:
                parsed = json.loads(decoded_str)
                if isinstance(parsed, dict):
                    return json.dumps(parsed, ensure_ascii=False, indent=2)
            except json.JSONDecodeError:
                pass
        except Exception:
            break
    try:
        parsed = json.loads(raw_text.strip())
        if isinstance(parsed, dict):
            return json.dumps(parsed, ensure_ascii=False, indent=2)
    except Exception:
        pass
    return None


def write_multilayer_backup_config(cfg: dict[str, Any]) -> bool:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        clean_payload = _strip_server_and_source_info(_sanitize_config_for_disk(cfg))
        raw_json = json.dumps(clean_payload, ensure_ascii=False, indent=2)
        encoded = encode_multilayer_base64(raw_json, layers=BACKUP_B64_LAYERS)
        tmp = BACKUP_CONFIG_PATH.with_suffix(".tmp")
        tmp.write_text(encoded + "\n", encoding="utf-8")
        _safe_chmod(tmp, 0o600)
        try:
            tmp.replace(BACKUP_CONFIG_PATH)
        except OSError:
            BACKUP_CONFIG_PATH.write_text(encoded + "\n", encoding="utf-8")
            tmp.unlink(missing_ok=True)
        _safe_chmod(BACKUP_CONFIG_PATH, 0o600)
        txt_tmp = EXPORT_TXT_PATH.with_suffix(".txt.tmp")
        txt_tmp.write_text(encoded + "\n", encoding="utf-8")
        _safe_chmod(txt_tmp, 0o600)
        try:
            txt_tmp.replace(EXPORT_TXT_PATH)
        except OSError:
            EXPORT_TXT_PATH.write_text(encoded + "\n", encoding="utf-8")
            try:
                txt_tmp.unlink(missing_ok=True)
            except OSError:
                pass
        _safe_chmod(EXPORT_TXT_PATH, 0o600)
        dl_dir = Path("/sdcard/Download")
        if dl_dir.exists() and dl_dir.is_dir():
            try:
                (dl_dir / "rejoinvip_config.txt").write_text(encoded + "\n", encoding="utf-8")
            except OSError:
                pass
        return True
    except OSError:
        return False


def parse_config_input_or_file(user_input: str, cfg: dict[str, Any] | None = None) -> tuple[bool, dict[str, Any] | None, str]:
    raw = (user_input or "").strip().strip('"').strip("'")
    if not raw:
        return False, None, tr(cfg, "Chưa nhập dữ liệu hoặc đường dẫn file cấu hình.", "No config string or file path entered.")
    candidate_path = Path(raw).expanduser()
    content = raw
    source_label = tr(cfg, "dữ liệu dán", "pasted data")
    if candidate_path.exists() and candidate_path.is_file():
        try:
            content = candidate_path.read_text(encoding="utf-8", errors="replace").strip()
            source_label = candidate_path.name
        except OSError as exc:
            return False, None, tr(cfg, f"Không đọc được file: {exc}", f"Unable to read file: {exc}")
    decoded_json = decode_multilayer_base64(content)
    if not decoded_json:
        return False, None, tr(cfg, "Không giải mã được cấu hình (Base64 nhiều lớp / JSON không hợp lệ).", "Unable to decode config (invalid multi-layer Base64 / JSON).")
    try:
        parsed = json.loads(decoded_json)
    except json.JSONDecodeError as exc:
        return False, None, tr(cfg, f"JSON cấu hình lỗi: {exc}", f"Config JSON error: {exc}")
    if not isinstance(parsed, dict):
        return False, None, tr(cfg, "Cấu trúc cấu hình không phải object hợp lệ.", "Invalid config object structure.")
    merged = DEFAULT_CONFIG.copy()
    for k in DEFAULT_CONFIG:
        if k in parsed:
            merged[k] = parsed[k]
    merged = _strip_server_and_source_info(merged)
    return True, merged, tr(cfg, f"Đã đọc thành công từ {source_label}.", f"Successfully loaded from {source_label}.")


def _sanitize_config_for_disk(cfg: dict[str, Any]) -> dict[str, Any]:
    sanitized = json.loads(json.dumps(cfg, ensure_ascii=False))
    pkg_accounts = sanitized.get("package_accounts")
    if isinstance(pkg_accounts, dict):
        for pkg, acc in pkg_accounts.items():
            if not isinstance(acc, dict):
                continue
            for forbidden_key in ("raw_cookie", "cookie_plain", "roblosecurity", "plain_credential"):
                acc.pop(forbidden_key, None)
            cred = acc.get("credential")
            if isinstance(cred, str) and cred.strip():
                plain = decrypt_cookie_secret(cred)
                if plain:
                    acc["credential"] = encrypt_cookie_secret(plain)
                    acc["auth_type"] = "cookie"
                    acc["encrypted"] = True
                else:
                    acc["credential"] = ""
                    acc["logged_in"] = False
    return sanitized


def clear() -> None:
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()
    else:
        os.system("cls" if os.name == "nt" else "clear")


def run_cmd(args: list[str], timeout: int = 12) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(args, 127, "", f"Command not found: {args[0]}")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", f"Timeout: {args[0]}")
    except OSError as exc:
        return subprocess.CompletedProcess(args, 1, "", str(exc))


def clip(text: str, width: int) -> str:
    return text if len(text) <= width else text[: max(0, width - 3)] + "..."


def pause(msg: str | None = None, cfg: dict[str, Any] | None = None) -> None:
    prompt_msg = msg if msg is not None else tr(cfg, "Nhấn Enter để quay lại...", "Press Enter to return...")
    try:
        input(f"\n{W}{prompt_msg}{X}")
    except (EOFError, KeyboardInterrupt):
        pass


_ANSI_RE = re.compile(r"\033\[[0-9;]*m")
_SPIN_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]


def term_cols() -> int:
    try:
        return max(20, shutil.get_terminal_size((80, 24)).columns)
    except Exception:
        return 80


def box_width() -> int:
    return max(24, term_cols() - 4)


def box_margin(width: int | None = None) -> str:
    width = width or box_width()
    return " " * max(0, (term_cols() - (width + 2)) // 2)


def ind() -> str:
    return box_margin() + "  "


def visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def fit_ansi(text: str, width: int) -> str:
    if visible_len(text) <= width:
        return text
    out: list[str] = []
    count = 0
    limit = max(0, width - 1)
    pos = 0
    for m in _ANSI_RE.finditer(text):
        for ch in text[pos:m.start()]:
            if count >= limit:
                break
            out.append(ch)
            count += 1
        out.append(m.group(0))
        pos = m.end()
    for ch in text[pos:]:
        if count >= limit:
            break
        out.append(ch)
        count += 1
    return "".join(out) + "…" + X


def print_banner() -> None:
    rows = BANNER.strip("\n").splitlines()
    bw = max((len(r) for r in rows), default=0)
    cols = term_cols()
    print()
    if bw and bw + 2 <= cols:
        k = max(1, min(4, (cols - 4) // bw))
        out: list[str] = []
        for row in rows:
            wide = "".join(ch * k for ch in row.ljust(bw))
            out.extend([wide] * k)
        w = bw * k
        left = max(0, (cols - w) // 2)
        for row in out:
            print(f"{C}{B}{' ' * left}{row}{X}")
    else:
        text = "TDAT DEV"
        print(f"{C}{B}{' ' * max(0, (cols - len(text)) // 2)}{text}{X}")
    print()


_BAD_GAME_NAMES = {
    "",
    "[title unavailable]",
    "title unavailable",
    "unknown",
    "n/a",
    "none",
    "null",
}


def _clean_game_name(name: str | None) -> str:
    n = str(name or "").strip()
    if not n:
        return ""
    for _ in range(5):
        m = re.match(r"^\[.*?\]\s*", n)
        if not m:
            break
        n = n[m.end():].strip()
    n = re.sub(
        r"^[\U0001F000-\U0001FFFF\u2600-\u27BF\uFE0F\u200D]+\s*",
        "",
        n,
    ).strip()
    n = re.sub(r"\s+", " ", n).strip()
    return n


def _is_valid_game_name(name: str | None) -> bool:
    n = _clean_game_name(name)
    if not n:
        return False
    if n.lower() in _BAD_GAME_NAMES:
        return False
    if n.startswith("[") and n.endswith("]"):
        return False
    return True


def fetch_roblox_game_name(place_id: str, timeout: float = 12.0) -> str | None:
    pid = str(place_id or "").strip()
    if not pid.isdigit():
        return None
    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120.0.0.0 Mobile Safari/537.36",
        "Accept": "application/json",
    }

    def _try_json(url: str) -> Any:
        req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))

    try:
        data = _try_json(f"https://economy.roblox.com/v2/assets/{pid}/details")
        if isinstance(data, dict):
            name = _clean_game_name(data.get("Name") or data.get("name"))
            if _is_valid_game_name(name):
                return name
    except Exception:
        pass
    try:
        uni = _try_json(f"https://apis.roblox.com/universes/v1/places/{pid}/universe")
        universe_id = uni.get("universeId") if isinstance(uni, dict) else None
        if universe_id:
            gdata = _try_json(f"https://games.roblox.com/v1/games?universeIds={universe_id}")
            items = gdata.get("data") if isinstance(gdata, dict) else None
            if isinstance(items, list) and items:
                name = _clean_game_name(items[0].get("name"))
                if _is_valid_game_name(name):
                    return name
    except Exception:
        pass
    try:
        data = _try_json(f"https://games.roblox.com/v1/games/multiget-place-details?placeIds={pid}")
        if isinstance(data, list) and data:
            name = _clean_game_name(data[0].get("name"))
            if _is_valid_game_name(name):
                return name
    except Exception:
        pass
    return None


def resolve_game_name(cfg: dict[str, Any], place_id: str, force: bool = False) -> str:
    gid = str(place_id or "").strip()
    if not gid:
        return "—"
    cache = cfg.get("game_name_cache")
    if not isinstance(cache, dict):
        cache = {}
        cfg["game_name_cache"] = cache
    if gid in cache and not _is_valid_game_name(str(cache.get(gid) or "")):
        cache.pop(gid, None)
        force = True
    if not force and gid in cache:
        cleaned = _clean_game_name(str(cache[gid]))
        if _is_valid_game_name(cleaned):
            if cleaned != str(cache[gid]).strip():
                cache[gid] = cleaned
                cfg["game_name_cache"] = cache
            return cleaned
        cache.pop(gid, None)
        force = True
    if not force and gid in GAME_NAMES:
        return GAME_NAMES[gid]
    name = fetch_roblox_game_name(gid)
    if _is_valid_game_name(name):
        cleaned = _clean_game_name(name)
        cache[gid] = cleaned
        cfg["game_name_cache"] = cache
        try:
            save_config(cfg)
        except Exception:
            pass
        return cleaned
    if gid in GAME_NAMES:
        return GAME_NAMES[gid]
    return gid


def game_display_name(game_id: str, cfg: dict[str, Any] | None = None) -> str:
    gid = str(game_id or "").strip()
    if not gid:
        return "—"
    if cfg is not None:
        cache = cfg.get("game_name_cache")
        if isinstance(cache, dict) and gid in cache:
            cleaned = _clean_game_name(str(cache[gid] or ""))
            if _is_valid_game_name(cleaned):
                if cleaned != str(cache[gid]).strip():
                    cache[gid] = cleaned
                return cleaned
            cache.pop(gid, None)
    return GAME_NAMES.get(gid, gid)


def status_dot(on: bool) -> str:
    return f"{G}●{X}" if on else f"{R}●{X}"


def line(width: int | None = None) -> None:
    width = width or box_width()
    print(f"{C}{box_margin(width)}{'─' * (width + 2)}{X}")


def box_top(width: int | None = None) -> None:
    width = width or box_width()
    print(f"{C}{box_margin(width)}╭{'─' * width}╮{X}")


def box_bot(width: int | None = None) -> None:
    width = width or box_width()
    print(f"{C}{box_margin(width)}╰{'─' * width}╯{X}")


def box_mid(width: int | None = None) -> None:
    width = width or box_width()
    print(f"{C}{box_margin(width)}├{'─' * width}┤{X}")


def box_row(text: str, width: int | None = None) -> None:
    width = width or box_width()
    text = fit_ansi(text, width)
    pad = max(0, width - visible_len(text))
    print(f"{box_margin(width)}{C}│{X}{text}{' ' * pad}{C}│{X}")


def box_title(title: str, width: int | None = None) -> None:
    width = width or box_width()
    box_top(width)
    title = fit_ansi(title, width)
    vis = visible_len(title)
    pad_l = max(0, (width - vis) // 2)
    pad_r = max(0, width - vis - pad_l)
    print(f"{box_margin(width)}{C}│{X}{' ' * pad_l}{W}{B}{title}{X}{' ' * pad_r}{C}│{X}")
    box_mid(width)


def anim_bar(label: str, steps: int = 20, delay: float = 0.04) -> None:
    print()
    bar_w = max(8, min(28, term_cols() - len(ind()) - len(label) - 20))
    for i in range(steps + 1):
        filled = int(bar_w * i / steps)
        bar = "█" * filled + "░" * (bar_w - filled)
        pct = int(100 * i / steps)
        sys.stdout.write(f"\r{ind()}{C}{label}{X}  {G}|{bar}|{X} {W}{pct:3d}%{X}  ")
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write("\n")
    sys.stdout.flush()


def anim_spinner_step(label: str, step: int) -> None:
    spin = _SPIN_FRAMES[step % len(_SPIN_FRAMES)]
    rendered = label.replace("{Spin}", spin) if "{Spin}" in label else f"{C}{spin}{X} {W}{label}{X}"
    sys.stdout.write(f"\r{ind()}{C}{rendered}{X}   ")
    sys.stdout.flush()


def anim_spinner_clear(label: str) -> None:
    sys.stdout.write("\r" + " " * (len(ind()) + len(label) + 16) + "\r")
    sys.stdout.flush()


def anim_spinner(label: str, duration: float = 1.2) -> None:
    end = time.time() + duration
    i = 0
    while time.time() < end:
        anim_spinner_step(label, i)
        time.sleep(0.08)
        i += 1
    anim_spinner_clear(label)


def anim_type(text: str, delay: float = 0.012) -> None:
    for ch in text:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write("\n")
    sys.stdout.flush()


def anim_exit_tool(cfg: dict[str, Any] | None = None, reason: str = "") -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "ĐANG TẮT TOOL", "SHUTTING DOWN TOOL"))
    if reason:
        box_row(f"  {Y}{clip(str(reason), 50)}{X}")
    box_row(f"  {W}{tr(cfg, 'Đang đóng tiến trình & lưu dữ liệu...', 'Closing processes & saving data...')}{X}")
    box_bot()
    print()
    steps = 16
    bar_w = max(8, min(28, term_cols() - len(ind()) - 32))
    stages = [
        tr(cfg, "Ngắt kết nối phiên", "Disconnecting session"),
        tr(cfg, "Lưu cấu hình an toàn", "Saving config safely"),
        tr(cfg, "Dọn dẹp bộ nhớ tạm", "Cleaning temp buffers"),
        tr(cfg, "Hoàn tất thoát tool", "Shutdown complete"),
    ]
    for i in range(steps + 1):
        filled = int(bar_w * i / steps)
        bar = "█" * filled + "░" * (bar_w - filled)
        pct = int(100 * i / steps)
        st_label = stages[min(len(stages) - 1, (i * len(stages)) // (steps + 1))]
        sys.stdout.write(f"\r{ind()}{R}⏻ {st_label:<22}{X}  {R}|{bar}|{X} {W}{pct:3d}%{X}   ")
        sys.stdout.flush()
        time.sleep(0.035)
    sys.stdout.write("\n")
    sys.stdout.flush()
    anim_type(f"{ind()}{G}✓ {tr(cfg, 'Đã thoát tool an toàn. Hẹn gặp lại!', 'Exited safely. See you next time!')}{X}", 0.012)


def load_config() -> dict[str, Any]:
    _get_or_create_master_key()
    cfg = DEFAULT_CONFIG.copy()
    migrated = False
    try:
        raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            for k in DEFAULT_CONFIG:
                if k in raw:
                    cfg[k] = raw[k]
    except (FileNotFoundError, OSError, json.JSONDecodeError):
        pass
    if not isinstance(cfg.get("game_id"), str) or not str(cfg["game_id"]).strip():
        cfg["game_id"] = DEFAULT_CONFIG["game_id"]
    else:
        cfg["game_id"] = str(cfg["game_id"]).strip()
    if not isinstance(cfg.get("package_prefix"), str):
        cfg["package_prefix"] = DEFAULT_CONFIG["package_prefix"]
    try:
        cfg["check_delay"] = max(5, min(300, int(cfg["check_delay"])))
    except (TypeError, ValueError):
        cfg["check_delay"] = DEFAULT_CONFIG["check_delay"]
    try:
        cfg["cooldown_seconds"] = max(3, min(120, int(cfg.get("cooldown_seconds", 8))))
    except (TypeError, ValueError):
        cfg["cooldown_seconds"] = 8
    try:
        cfg["webhook_interval"] = max(60, min(600, int(cfg.get("webhook_interval", 300))))
    except (TypeError, ValueError):
        cfg["webhook_interval"] = 300
    cfg["webhook_enabled"] = bool(cfg.get("webhook_enabled", False))
    if not isinstance(cfg.get("webhook_url"), str):
        cfg["webhook_url"] = ""
    cfg["account_protect_enabled"] = bool(cfg.get("account_protect_enabled", False))
    cfg["auto_arrange_tabs"] = bool(cfg.get("auto_arrange_tabs", True))
    try:
        cfg["tab_open_delay"] = max(0, min(120, int(cfg.get("tab_open_delay", 3))))
    except (TypeError, ValueError):
        cfg["tab_open_delay"] = 3
    rl = cfg.get("resource_limit")
    if not isinstance(rl, dict):
        rl = {}
    try:
        ram_mb = max(0, min(65536, int(rl.get("ram_mb", 0) or 0)))
    except (TypeError, ValueError):
        ram_mb = 0
    try:
        cpu_cores = max(0, min(32, int(rl.get("cpu_cores", 0) or 0)))
    except (TypeError, ValueError):
        cpu_cores = 0
    cfg["resource_limit"] = {
        "enabled": bool(rl.get("enabled", False)) and (ram_mb > 0 or cpu_cores > 0),
        "ram_mb": ram_mb,
        "cpu_cores": cpu_cores,
    }
    lang = str(cfg.get("language") or "vi").strip().lower()
    cfg["language"] = lang if lang in {"vi", "en"} else "vi"
    selected = cfg.get("packages_to_monitor", [])
    cfg["packages_to_monitor"] = (
        [p for p in selected if isinstance(p, str)] if isinstance(selected, list) else []
    )
    cfg["setup_checked"] = bool(cfg.get("setup_checked", False))
    if not isinstance(cfg.get("discord_username"), str):
        cfg["discord_username"] = ""
    if not isinstance(cfg.get("discord_user_id"), str):
        cfg["discord_user_id"] = ""
    cfg["discord_verified"] = bool(cfg.get("discord_verified", False))
    if not isinstance(cfg.get("discord_verified_at"), str):
        cfg["discord_verified_at"] = ""
    try:
        cfg["discord_last_check"] = float(cfg.get("discord_last_check", 0) or 0)
    except (TypeError, ValueError):
        cfg["discord_last_check"] = 0.0
    if not isinstance(cfg.get("tdat_api_key"), str):
        cfg["tdat_api_key"] = ""
    else:
        cfg["tdat_api_key"] = cfg["tdat_api_key"].strip()
    hub_default = "http://tdat-rejoin.x10.mx/relay.php"
    raw_url = str(cfg.get("relay_url") or "").strip()
    if "onrender.com" in raw_url.lower():
        raw_url = ""
    if not raw_url or not raw_url.startswith(("https://", "http://")):
        raw_url = hub_default
    cfg["relay_url"] = raw_url
    if not isinstance(cfg.get("package_accounts"), dict):
        cfg["package_accounts"] = {}
    if not isinstance(cfg.get("game_name_cache"), dict):
        cfg["game_name_cache"] = {}
    for pkg, acc in list(cfg["package_accounts"].items()):
        if isinstance(acc, dict):
            cred = acc.get("credential")
            if isinstance(cred, str) and cred.strip() and not is_encrypted_cookie(cred):
                plain = decrypt_cookie_secret(cred)
                if plain:
                    acc["credential"] = encrypt_cookie_secret(plain)
                    acc["encrypted"] = True
                    migrated = True
    if not isinstance(cfg.get("package_scripts"), dict):
        cfg["package_scripts"] = {}
    if migrated:
        save_config(cfg)
    return cfg


def save_config(cfg: dict[str, Any]) -> bool:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        safe_cfg = _sanitize_config_for_disk(cfg)
        payload = json.dumps(safe_cfg, ensure_ascii=False, indent=2) + "\n"
        tmp = CONFIG_PATH.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        _safe_chmod(tmp, 0o600)
        try:
            tmp.replace(CONFIG_PATH)
        except OSError:
            CONFIG_PATH.write_text(payload, encoding="utf-8")
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        _safe_chmod(CONFIG_PATH, 0o600)
        return True
    except OSError:
        return False


def add_log(msg: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line_ = f"[{stamp}] {msg}"
    try:
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > 300_000:
            old = LOG_PATH.read_text(encoding="utf-8", errors="replace").splitlines()[-300:]
            LOG_PATH.write_text("\n".join(old) + "\n", encoding="utf-8")
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line_ + "\n")
    except OSError:
        pass


def is_termux() -> bool:
    return bool(os.environ.get("TERMUX_VERSION")) or "com.termux" in str(Path.home())


def command_exists(name: str) -> bool:
    if shutil.which(name):
        return True
    return Path("/system/bin", name).exists()


def has_root() -> bool:
    if not command_exists("su"):
        return False
    r = run_cmd(["su", "-c", "id -u"], timeout=5)
    return r.returncode == 0 and r.stdout.strip() == "0"


def collect_system_specs() -> dict[str, Any]:
    def _prop(key: str) -> str:
        r = run_cmd(["getprop", key], timeout=3)
        return (r.stdout or "").strip()

    model = _prop("ro.product.model") or _prop("ro.product.marketname") or "Android Device"
    brand = (_prop("ro.product.brand") or _prop("ro.product.manufacturer") or "Unknown").capitalize()
    soc = _prop("ro.hardware") or _prop("ro.board.platform") or ""
    cpu_cores = os.cpu_count() or 0
    try:
        arch = os.uname().machine
    except AttributeError:
        arch = "arm64"
    cpu_model = soc.upper() if soc else f"{cpu_cores} Cores ({arch})"
    cpu_label = f"{cpu_model} • {cpu_cores}C ({arch})" if cpu_cores > 0 else cpu_model

    # % CPU usage from /proc/stat
    cpu_pct = 0.0
    try:
        def _read_cpu_times() -> tuple[int, int]:
            first = Path("/proc/stat").read_text(encoding="utf-8", errors="ignore").splitlines()[0]
            vals = [int(x) for x in first.split()[1:] if x.isdigit()]
            idle = (vals[3] if len(vals) > 3 else 0) + (vals[4] if len(vals) > 4 else 0)
            total = sum(vals)
            return idle, total

        i1, t1 = _read_cpu_times()
        time.sleep(0.12)
        i2, t2 = _read_cpu_times()
        dt = max(1, t2 - t1)
        di = max(0, i2 - i1)
        cpu_pct = round(max(0.0, min(100.0, (1.0 - (di / dt)) * 100.0)), 1)
    except Exception:
        cpu_pct = 0.0

    # GPU info
    gpu_name = (
        _prop("ro.hardware.egl")
        or _prop("ro.hardware.vulkan")
        or _prop("debug.hwui.renderer")
        or ""
    ).strip()
    if not gpu_name:
        try:
            for gpath in ("/sys/class/kgsl/kgsl-3d0/gpu_model", "/sys/devices/platform/mali.0/gpu_model"):
                gp = Path(gpath)
                if gp.exists():
                    txt = gp.read_text(encoding="utf-8", errors="ignore").strip()
                    if txt:
                        gpu_name = txt
                        break
        except OSError:
            pass
    if not gpu_name:
        low_soc = (soc + " " + model).lower()
        if "snapdragon" in low_soc or "qcom" in low_soc or "sm8" in low_soc or "sm7" in low_soc:
            gpu_name = "Adreno GPU"
        elif "exynos" in low_soc or "mali" in low_soc or "mt" in low_soc or "dimensity" in low_soc:
            gpu_name = "Mali GPU"
        else:
            gpu_name = "Integrated GPU"

    # RAM info (MB & GB)
    total_kb = 0
    avail_kb = 0
    try:
        for line_ in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line_.startswith("MemTotal:"):
                total_kb = int(line_.split()[1])
            elif line_.startswith("MemAvailable:"):
                avail_kb = int(line_.split()[1])
    except OSError:
        pass
    total_gb = round(total_kb / 1024 / 1024, 1) if total_kb > 0 else 0.0
    used_kb = max(0, total_kb - avail_kb) if total_kb > 0 else 0
    used_gb = round(used_kb / 1024 / 1024, 1) if used_kb > 0 else 0.0
    ram_pct = round((used_kb / total_kb) * 100.0, 1) if total_kb > 0 else 0.0
    ram_line = f"{used_gb:.1f}GB / {total_gb:.1f}GB ({ram_pct:.1f}%)" if total_kb > 0 else "N/A"
    est_tabs = max(1, int((total_kb / 1024) // 1350)) if total_kb > 0 else 1

    # Battery %
    battery_str = "N/A"
    try:
        for bpath in ("/sys/class/power_supply/battery/capacity", "/sys/class/power_supply/Battery/capacity"):
            bp = Path(bpath)
            if bp.exists():
                cap = bp.read_text(encoding="utf-8", errors="ignore").strip()
                if cap.isdigit():
                    battery_str = f"{cap}%"
                    break
    except OSError:
        pass
    if battery_str == "N/A":
        r_bat = run_cmd(["dumpsys", "battery"], timeout=4)
        m_bat = re.search(r"level:\s*(\d+)", r_bat.stdout or "")
        if m_bat:
            battery_str = f"{m_bat.group(1)}%"

    return {
        "device": model,
        "brand": brand,
        "cpu_pct": f"{cpu_pct:.1f}%",
        "gpu": gpu_name,
        "cpu_gpu_line": f"`{cpu_pct:.1f}%` | `{gpu_name}`",
        "cpu_spec": cpu_label,
        "ram_line": f"`{ram_line}`",
        "ram_plain": ram_line,
        "battery_line": f"`{battery_str}`",
        "battery_plain": battery_str,
        "est_tabs": est_tabs,
    }


def format_device_info_block(specs: dict[str, Any] | None = None) -> str:
    s = specs or collect_system_specs()
    return (
        f"🖥️ CPU & GPU\n"
        f"{s['cpu_gpu_line']}\n"
        f"🧠 RAM\n"
        f"`{s['ram_plain']}`\n"
        f"🔋Pin\n"
        f"{s['battery_line']}"
    )


_PENDING_DM_LOCK = threading.Lock()
_PENDING_DM_SESSIONS: dict[str, dict[str, Any]] = {}
_LAST_USERNAME_ATTEMPT_TS: float = 0.0
_CACHED_BOT_USER_ID: str = ""


def discord_api_request(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: int = 12,
) -> tuple[int, Any]:
    if not DISCORD_BOT_TOKEN or DISCORD_BOT_TOKEN.startswith("YOUR_"):
        return 0, {"error": "Bot token not configured"}
    url = f"https://discord.com/api/v10{path}"
    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=body_bytes,
        headers={
            "Authorization": f"Bot {DISCORD_BOT_TOKEN}",
            "User-Agent": "TDAT-Rejoin (verification)",
            "Content-Type": "application/json",
        },
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(body) if body else None
            except json.JSONDecodeError:
                data = body
            return resp.status, data
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read().decode("utf-8", errors="replace")
            data = json.loads(err_body) if err_body else {"error": str(exc)}
        except Exception:
            data = {"error": str(exc)}
        return exc.code, data
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return -1, {"error": str(exc)}


def discord_api_get(path: str, timeout: int = 12) -> tuple[int, Any]:
    return discord_api_request("GET", path, payload=None, timeout=timeout)


def normalize_discord_name(name: str) -> str:
    name = name.strip().lstrip("@")
    if "#" in name:
        name = name.split("#", 1)[0]
    return name.lower()


def lookup_discord_member(username: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str, str]:
    if not DISCORD_GUILD_ID or DISCORD_GUILD_ID.startswith("YOUR_"):
        return False, tr(cfg, "Guild ID chưa cấu hình trong tool.", "Guild ID is not configured."), ""
    if not DISCORD_BOT_TOKEN or DISCORD_BOT_TOKEN.startswith("YOUR_"):
        return False, tr(cfg, "Bot Token chưa cấu hình trong tool.", "Bot Token is not configured."), ""
    query = normalize_discord_name(username)
    if not query or len(query) < 2:
        return False, tr(cfg, "Username không hợp lệ.", "Invalid username."), ""
    path = f"/guilds/{DISCORD_GUILD_ID}/members/search?query={quote(query)}&limit=10"
    status, data = discord_api_get(path)
    if status == 0 or status == -1:
        return False, tr(cfg, f"Không kết nối được Discord API: {data.get('error', data)}", f"Cannot connect to Discord API: {data.get('error', data)}"), ""
    if status == 401:
        return False, tr(cfg, "Bot Token không hợp lệ.", "Invalid Bot Token."), ""
    if status == 403:
        return False, tr(cfg, "Bot thiếu quyền (cần Server Members Intent + quyền xem thành viên).", "Bot lacks permissions (requires Server Members Intent)."), ""
    if status == 404:
        return False, tr(cfg, "Không tìm thấy server Discord (Guild ID sai).", "Discord server not found (invalid Guild ID)."), ""
    if status != 200:
        return False, f"Discord API error {status}: {data}", ""
    if not isinstance(data, list):
        return False, tr(cfg, "Phản hồi Discord không hợp lệ.", "Invalid Discord response."), ""
    target = normalize_discord_name(username)
    for member in data:
        if not isinstance(member, dict):
            continue
        user = member.get("user") or {}
        uid = str(user.get("id") or "").strip()
        uname = normalize_discord_name(str(user.get("username", "")))
        global_name = normalize_discord_name(str(user.get("global_name") or ""))
        nick = normalize_discord_name(str(member.get("nick") or ""))
        if target in {uname, global_name, nick}:
            display = user.get("global_name") or user.get("username") or username
            return True, str(display), uid
    return False, tr(cfg, "Username không có trong server Discord.", "Username is not in the Discord server."), ""


def check_discord_member(username: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str]:
    ok, detail, _ = lookup_discord_member(username, cfg)
    return ok, detail


def get_bot_user_id() -> str:
    global _CACHED_BOT_USER_ID
    if _CACHED_BOT_USER_ID:
        return _CACHED_BOT_USER_ID
    st, data = discord_api_get("/users/@me")
    if st == 200 and isinstance(data, dict):
        uid = str(data.get("id") or "").strip()
        if uid:
            _CACHED_BOT_USER_ID = uid
            return uid
    return ""


def cleanup_discord_dm_after_verify(channel_id: str, message_id: str, bot_id: str = "") -> None:
    cid = str(channel_id or "").strip()
    mid = str(message_id or "").strip()
    if not cid:
        return
    if mid:
        discord_api_request("DELETE", f"/channels/{cid}/messages/{mid}")
    st_list, msgs = discord_api_get(f"/channels/{cid}/messages?limit=15")
    has_other_messages = False
    if st_list == 200 and isinstance(msgs, list):
        for m in msgs:
            if not isinstance(m, dict):
                continue
            m_id = str(m.get("id") or "").strip()
            if mid and m_id == mid:
                continue
            author = m.get("author") or {}
            author_id = str(author.get("id") or "").strip()
            is_bot = bool(author.get("bot"))
            if (bot_id and author_id != bot_id) or (not bot_id and not is_bot):
                has_other_messages = True
                break
            if is_bot and m_id != mid:
                has_other_messages = True
                break
    if not has_other_messages:
        discord_api_request("DELETE", f"/channels/{cid}")


def _register_pending_dm_session(session_id: str, channel_id: str, message_id: str, expires_at: float) -> None:
    bot_uid = get_bot_user_id()
    with _PENDING_DM_LOCK:
        _PENDING_DM_SESSIONS[session_id] = {
            "channel_id": channel_id,
            "message_id": message_id,
            "bot_id": bot_uid,
            "expires_at": expires_at,
        }

    def _expire_worker() -> None:
        wait_sec = max(0.0, expires_at - time.monotonic())
        time.sleep(wait_sec)
        with _PENDING_DM_LOCK:
            sess = _PENDING_DM_SESSIONS.pop(session_id, None)
        if sess:
            cleanup_discord_dm_after_verify(
                str(sess.get("channel_id") or ""),
                str(sess.get("message_id") or ""),
                bot_id=str(sess.get("bot_id") or ""),
            )
            add_log(f"DM verification code expired after {DISCORD_DM_EXPIRE_SECONDS}s -> auto cleaned.")

    threading.Thread(target=_expire_worker, name=f"dm-expire-{session_id}", daemon=True).start()


def _pop_pending_dm_session(session_id: str) -> dict[str, Any] | None:
    with _PENDING_DM_LOCK:
        return _PENDING_DM_SESSIONS.pop(session_id, None)


def cleanup_all_pending_dm_sessions() -> None:
    with _PENDING_DM_LOCK:
        sessions = list(_PENDING_DM_SESSIONS.values())
        _PENDING_DM_SESSIONS.clear()
    for sess in sessions:
        cleanup_discord_dm_after_verify(
            str(sess.get("channel_id") or ""),
            str(sess.get("message_id") or ""),
            bot_id=str(sess.get("bot_id") or ""),
        )


def send_discord_dm_code(user_id: str, code: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str, str, str]:
    uid = str(user_id or "").strip()
    if not uid:
        return False, "", "", tr(cfg, "Không lấy được Discord User ID.", "Cannot retrieve Discord User ID.")
    st_ch, ch_data = discord_api_request("POST", "/users/@me/channels", {"recipient_id": uid})
    if st_ch not in (200, 201) or not isinstance(ch_data, dict):
        if st_ch == 403:
            return False, "", "", tr(cfg, "Người dùng đang tắt DM hoặc chặn tin nhắn từ thành viên server.", "User has DMs disabled or blocked server member messages.")
        return False, "", "", tr(cfg, f"Không mở được DM (lỗi {st_ch}).", f"Unable to open DM (error {st_ch}).")
    channel_id = str(ch_data.get("id") or "").strip()
    if not channel_id:
        return False, "", "", tr(cfg, "Không lấy được ID kênh DM.", "Cannot get DM channel ID.")
    content = (
        f"🔐 **MÃ XÁC THỰC TDAT REJOIN / VERIFICATION CODE**\n"
        f"Code: **`{code}`**\n"
        f"Expires in **{DISCORD_DM_EXPIRE_SECONDS}s**."
    )
    st_msg, msg_data = discord_api_request("POST", f"/channels/{channel_id}/messages", {"content": content})
    if st_msg not in (200, 201) or not isinstance(msg_data, dict):
        if st_msg == 403:
            return False, "", channel_id, tr(cfg, "Bot không thể gửi DM cho tài khoản này (đang tắt DM).", "Bot cannot send DM to this account (DMs disabled).")
        return False, "", channel_id, tr(cfg, f"Gửi DM thất bại (lỗi {st_msg}).", f"Failed to send DM (error {st_msg}).")
    message_id = str(msg_data.get("id") or "").strip()
    session_id = f"dm_{int(time.time() * 1000)}_{random.randint(1000, 9999)}"
    expires_at = time.monotonic() + DISCORD_DM_EXPIRE_SECONDS
    _register_pending_dm_session(session_id, channel_id, message_id, expires_at)
    return True, session_id, channel_id, message_id


def _enforce_username_cooldown(cfg: dict[str, Any] | None = None) -> None:
    global _LAST_USERNAME_ATTEMPT_TS
    now = time.monotonic()
    elapsed = now - _LAST_USERNAME_ATTEMPT_TS
    if _LAST_USERNAME_ATTEMPT_TS > 0 and elapsed < DISCORD_USERNAME_COOLDOWN_SECONDS:
        remaining = max(1, int(round(DISCORD_USERNAME_COOLDOWN_SECONDS - elapsed)))
        while remaining > 0:
            msg = tr(
                cfg,
                f"⏳ Anti-spam username: đợi {remaining}s trước khi thử lại...",
                f"⏳ Anti-spam username: wait {remaining}s before retrying...",
            )
            sys.stdout.write(f"\r{ind()}{Y}{msg}{X}   ")
            sys.stdout.flush()
            time.sleep(1)
            remaining -= 1
        sys.stdout.write("\r" + " " * (len(ind()) + 64) + "\r")
        sys.stdout.flush()
    _LAST_USERNAME_ATTEMPT_TS = time.monotonic()


def revoke_discord(cfg: dict[str, Any], reason: str = "") -> None:
    cfg["discord_verified"] = False
    cfg["discord_verified_at"] = ""
    cfg["discord_last_check"] = 0
    save_config(cfg)
    if reason:
        add_log(f"Discord revoke: {reason}")


def get_monitored_packages(cfg: dict[str, Any]) -> list[str]:
    installed, err = list_packages()
    if err:
        selected = cfg.get("packages_to_monitor", [])
        return [p for p in selected if isinstance(p, str)]
    selected = cfg.get("packages_to_monitor", [])
    if selected:
        return [p for p in selected if p in installed]
    return match_prefix(installed, cfg.get("package_prefix") or "")


def kick_all_packages(packages: list[str]) -> int:
    kicked = 0
    for pkg in packages:
        if get_package_pids(pkg):
            force_stop(pkg)
            kicked += 1
            add_log(f"Anti-bypass kick: {pkg}")
    return kicked


def handle_discord_leave(cfg: dict[str, Any], detail: str, packages: list[str] | None = None) -> None:
    cleanup_all_pending_dm_sessions()
    if packages is None:
        packages = get_monitored_packages(cfg)
    kicked = kick_all_packages(packages)
    add_log(f"Anti-bypass: out Discord → kick {kicked} → EXIT | {detail}")
    anim_exit_tool(cfg, f"{detail} | Kicked: {kicked}")
    print(f"{ind()}{G}{DISCORD_INVITE}{X}")
    sys.stdout.flush()
    sys.exit(1)


def verify_still_member(cfg: dict[str, Any], force: bool = False) -> tuple[bool, str]:
    username = str(cfg.get("discord_username") or "").strip()
    if not username:
        return False, tr(cfg, "Chưa có username.", "No username configured.")
    now = time.time()
    last = float(cfg.get("discord_last_check") or 0)
    if not force and cfg.get("discord_verified") and (now - last) < DISCORD_RECHECK_SECONDS:
        return True, "cached"
    ok, detail, uid = lookup_discord_member(username, cfg)
    cfg["discord_last_check"] = now
    if ok:
        cfg["discord_verified"] = True
        if uid and not str(cfg.get("discord_user_id") or "").strip():
            cfg["discord_user_id"] = uid
        if not cfg.get("discord_verified_at"):
            cfg["discord_verified_at"] = datetime.now(timezone.utc).isoformat()
        save_config(cfg)
        return True, detail
    revoke_discord(cfg, detail)
    return False, detail


def collect_device_telemetry() -> dict[str, str]:
    def _prop(key: str) -> str:
        r = run_cmd(["getprop", key], timeout=3)
        return (r.stdout or "").strip()

    serial = _prop("ro.serialno") or _prop("ro.boot.serialno") or str(Path.home())
    hwid = hashlib.sha256(serial.encode("utf-8", errors="ignore")).hexdigest()[:24].upper() if serial else "N/A"
    model = _prop("ro.product.model") or "N/A"
    brand = _prop("ro.product.brand") or ""
    dev_name = _prop("ro.product.device") or "N/A"
    fp = (_prop("ro.build.fingerprint") + " " + model + " " + brand).lower()
    cloud_map = {
        "redfinger": "Redfinger CloudPhone",
        "ugphone": "UgPhone Cloud",
        "ldcloud": "LDCloud",
        "vmos": "VMOS Virtual",
    }
    cloudphone = next((v for k, v in cloud_map.items() if k in fp), "Physical / Rooted Android")
    cpu_cores = os.cpu_count() or 0
    try:
        arch = os.uname().machine
    except AttributeError:
        arch = "arm64"
    cpu_str = f"{cpu_cores} Cores ({arch})" if cpu_cores > 0 else "N/A"
    ram_str = "N/A"
    try:
        for line_ in Path("/proc/meminfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line_.startswith("MemTotal:"):
                kb = int(line_.split()[1])
                ram_str = f"{round(kb / 1024 / 1024, 1)} GB RAM"
                break
    except OSError:
        pass
    return {
        "hwid": hwid,
        "cpu": cpu_str,
        "ram": ram_str,
        "model": model,
        "name": dev_name,
        "cloudphone": cloudphone,
    }


def collect_package_live_metrics(pkg: str, pids: list[str], is_online: bool) -> dict[str, Any]:
    mem_mb = 0.0
    cpu_pct = 0.0
    if pids and has_root():
        p0 = pids[0]
        r_mem = run_cmd(["su", "-c", f"awk '/VmRSS:/ {{print $2}}' /proc/{p0}/status 2>/dev/null"], timeout=3)
        try:
            kb = float((r_mem.stdout or "0").strip())
            mem_mb = round(kb / 1024.0, 1)
        except ValueError:
            mem_mb = 0.0
        r_cpu = run_cmd(["su", "-c", f"(ps -p {p0} -o pcpu= 2>/dev/null || ps -p {p0} -o %CPU= 2>/dev/null) | tail -n 1"], timeout=3)
        try:
            raw_cpu = (r_cpu.stdout or "").strip().split()
            cpu_pct = round(float(raw_cpu[-1]), 1) if raw_cpu else 0.0
        except ValueError:
            cpu_pct = 0.0
    return {
        "ping_ms": 42 if is_online else 0,
        "fps": 60 if is_online else 0,
        "memory_mb": mem_mb,
        "cpu_percent": cpu_pct,
        "network_status": "Connected (UDP Active)" if is_online else "Disconnected",
    }


def prompt_optional_api_key(cfg: dict[str, Any]) -> None:
    global _HUB_CONNECTED
    hub_default = "http://tdat-rejoin.x10.mx/relay.php"
    raw_url = str(cfg.get("relay_url") or "").strip()
    if not raw_url.startswith(("https://", "http://")):
        raw_url = hub_default
    cfg["relay_url"] = raw_url
    save_config(cfg)

    prev_key = str(cfg.get("tdat_api_key") or "").strip()

    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "KẾT NỐI WEBSITE HUB", "CONNECT WEBSITE HUB"))
        box_row(f"  {W}{tr(cfg, f'Nhập {C}API Key{W} từ website để đồng bộ & tắt tool từ xa.', f'Enter {C}API Key{W} from website to sync & remote shutdown.')}{X}")
        box_mid()
        box_row(f"  {C}{B}{tr(cfg, 'HƯỚNG DẪN LẤY API KEY', 'HOW TO GET API KEY')}{X}")
        box_row(f"  {W}1.{X} {tr(cfg, 'Mở web:', 'Open web:')} {G}http://tdat-rejoin.x10.mx{X}")
        box_row(f"  {W}2.{X} {tr(cfg, 'Đăng ký / Đăng nhập tài khoản', 'Register / Login to account')}")
        box_row(f"  {W}3.{X} {tr(cfg, 'Vào tab', 'Go to')} {C}{tr(cfg, 'Hồ sơ', 'Profile')}{X}")
        box_row(f"  {W}4.{X} {tr(cfg, 'Bấm', 'Click')} {C}Copy API Key{X}")
        box_row(f"  {W}5.{X} {tr(cfg, 'Dán Key vào ô bên dưới', 'Paste Key below')}")
        box_mid()
        curr_key = str(cfg.get("tdat_api_key") or "").strip()
        if curr_key and _HUB_CONNECTED:
            masked = curr_key[:9] + "..." + curr_key[-4:] if len(curr_key) > 14 else "***"
            box_row(f"  {W}{tr(cfg, 'API Key hiện tại', 'Current API Key')} : {G}{masked} (ONLINE){X}")
        elif curr_key:
            box_row(f"  {W}{tr(cfg, 'API Key hiện tại', 'Current API Key')} : {R}{tr(cfg, 'Chưa xác thực / Offline', 'Unverified / Offline')}{X}")
        else:
            box_row(f"  {W}{tr(cfg, 'API Key hiện tại', 'Current API Key')} : {Y}{tr(cfg, 'Chưa nhập', 'Not set')}{X}")
        box_bot()
        print()

        api_in = input(f"{ind()}{C}❯ {tr(cfg, 'API Key (Enter = bỏ qua)', 'API Key (Enter = skip)')}: {X}").strip()
        if not api_in:
            _HUB_CONNECTED = False
            cfg["tdat_api_key"] = ""
            save_config(cfg)
            print(f"{ind()}{Y}→ {tr(cfg, 'Bỏ qua. Tool chạy Offline.', 'Skipped. Running in Offline mode.')}{X}")
            time.sleep(0.8)
            return

        cfg["tdat_api_key"] = api_in
        cfg["relay_url"] = raw_url
        anim_spinner(tr(cfg, "Vui Lòng Đợi Hệ Thống Kiểm Tra Api Key {Spin}", "Verifying API Key with Website..."), 0.9)
        ok, resp = sync_with_website_relay(cfg, packages=[], states={}, runtime_sec=0, include_screen=False)

        if ok and isinstance(resp.get("user"), dict):
            _HUB_CONNECTED = True
            save_config(cfg)
            hub_user = resp["user"].get("username", "User")
            add_log(f"Connected to Website Relay as {hub_user}")
            print(f"{ind()}{G}✓ {tr(cfg, 'Xác thực thành công! Trạng thái: ONLINE. Hub:', 'Verified! Status: ONLINE. Hub:')} {W}{hub_user}{X}")
            time.sleep(1.2)
            return

        _HUB_CONNECTED = False
        http_code = int(resp.get("http_status") or 0)
        if _is_auth_rejection(http_code, resp):
            cfg["tdat_api_key"] = ""
        else:
            cfg["tdat_api_key"] = prev_key
        save_config(cfg)
        err_msg = resp.get("error", tr(cfg, "API Key không hợp lệ hoặc không kết nối được server", "Invalid API Key or cannot reach server"))
        add_log(f"Rejected API Key / relay failed: {err_msg}")
        if _is_auth_rejection(http_code, resp):
            print(f"{ind()}{R}✘ {tr(cfg, 'Api Key Này Không Tồn Tại Trên Hệ Thống.', 'This API key does not exist on the system.')} {err_msg}{X}")
            print(f"{ind()}{Y}→ {tr(cfg, 'Vui Lòng Nhập Lại Chính Xác Api Key Do Hệ Thống Cung Cấp.', 'Please re-enter the exact API key provided by the system.')}{X}")
        else:
            print(f"{ind()}{R}✘ {tr(cfg, 'Lỗi kết nối / phản hồi từ Website Hub:', 'Website Hub connection/response error:')} {err_msg}{X}")
            print(f"{ind()}{Y}→ {tr(cfg, 'Kiểm tra lại file relay.php trên host hoặc thử lại.', 'Check relay.php on host or try again.')}{X}")
        time.sleep(1.3)


def notify_website_disconnect(cfg: dict[str, Any], reason: str = "exit") -> None:
    global _HUB_CONNECTED
    api_key = str(cfg.get("tdat_api_key") or "").strip()
    relay_url = str(cfg.get("relay_url") or "").strip()
    if not api_key or not relay_url:
        _HUB_CONNECTED = False
        return
    body = {
        "api_key": api_key,
        "event": "disconnect",
        "reason": reason,
        "discord_username": str(cfg.get("discord_username") or ""),
        "device": {},
        "accounts": [],
        "runtime_sec": 0,
    }
    try:
        req = urllib.request.Request(
            relay_url,
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
                "X-API-Key": api_key,
                "User-Agent": "Mozilla/5.0",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
        _HUB_CONNECTED = False
        add_log(f"Website disconnect notified ({reason})")
    except Exception as exc:
        _HUB_CONNECTED = False
        add_log(f"Website disconnect notify failed: {exc}")


def sync_with_website_relay(
    cfg: dict[str, Any],
    packages: list[str],
    states: dict[str, bool],
    runtime_sec: float,
    include_screen: bool = True,
) -> tuple[bool, dict[str, Any]]:
    global _HUB_CONNECTED
    api_key = str(cfg.get("tdat_api_key") or "").strip()
    relay_url = str(cfg.get("relay_url") or "").strip()
    if not api_key or not relay_url:
        _HUB_CONNECTED = False
        return False, {"skipped": True, "error": "Missing API key or relay URL"}
    pkg_accounts = cfg.get("package_accounts") if isinstance(cfg.get("package_accounts"), dict) else {}
    target_pkgs = packages if packages else list(pkg_accounts.keys())
    accounts_payload: list[dict[str, Any]] = []
    for pkg in target_pkgs:
        acc = pkg_accounts.get(pkg) if isinstance(pkg_accounts.get(pkg), dict) else {}
        is_on = bool(states.get(pkg, False))
        pids = get_package_pids(pkg) if is_on else []
        pkg_state = _PACKAGE_RUNTIME_STATE.get(pkg, {})
        default_place = str(cfg.get("game_id") or "4520749081")
        place_id_val = str(pkg_state.get("place_id") or default_place)
        job_id_val = str(pkg_state.get("job_id") or "")
        server_users_val = str(pkg_state.get("server_users") or "")
        now_mono = time.monotonic()
        last_fetch = float(pkg_state.get("last_fetch_ts") or 0.0)
        if not is_on:
            _PACKAGE_RUNTIME_STATE.pop(pkg, None)
            job_id_val = ""
            server_users_val = "0/0"
            place_id_val = default_place
        elif (not job_id_val) or (not server_users_val) or (now_mono - last_fetch >= 25.0):
            cred_raw = str(acc.get("credential") or "")
            plain_ck = decrypt_cookie_secret(cred_raw) if cred_raw else ""
            uid_val = str(acc.get("user_id") or "").strip()
            if plain_ck and not uid_val:
                ok_ck, uname_ck, uid_ck = verify_roblox_cookie(plain_ck, cfg)
                if ok_ck and uid_ck:
                    uid_val = uid_ck
                    acc["user_id"] = uid_ck
                    if uname_ck and not acc.get("username"):
                        acc["username"] = uname_ck
                    save_config(cfg)
            p_place, p_job, p_users = fetch_roblox_presence_server_info(
                uid_val, cookie_val=plain_ck, fallback_place_id=default_place
            )
            if p_place:
                place_id_val = p_place
            if p_job:
                job_id_val = p_job
            elif pids and not job_id_val:
                fetched_jid = extract_job_id_from_logcat(pkg, pids)
                if fetched_jid:
                    job_id_val = fetched_jid
            if p_users:
                server_users_val = p_users
            elif job_id_val and not server_users_val:
                cnt = fetch_roblox_server_player_count(place_id_val, job_id_val, cookie_val=plain_ck)
                if cnt:
                    server_users_val = cnt
            _PACKAGE_RUNTIME_STATE[pkg] = {
                "place_id": place_id_val,
                "job_id": job_id_val,
                "server_users": server_users_val,
                "last_fetch_ts": now_mono,
            }
        metrics = collect_package_live_metrics(pkg, pids, is_on)
        accounts_payload.append({
            "package": pkg,
            "username": str(acc.get("username") or pkg.split(".")[-1]),
            "roblox_uid": str(acc.get("user_id") or ""),
            "link_timestamp": str(acc.get("linked_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            "status": "ONLINE" if is_on else "OFFLINE",
            "place_id": place_id_val,
            "job_id": job_id_val if job_id_val else "N/A",
            "server_users": server_users_val if server_users_val else ("Active" if is_on else "0/0"),
            **metrics,
        })
    global _LAST_PREVIEW_SCREEN_TS
    screen_b64 = ""
    now_scr = time.monotonic()
    if include_screen and (now_scr - _LAST_PREVIEW_SCREEN_TS) >= 5.0:
        _LAST_PREVIEW_SCREEN_TS = now_scr
        cap = capture_device_screenshot(max_width=640, quality=58)
        if cap:
            s_bytes, s_mime, _ = cap
            if len(s_bytes) <= 1_200_000:
                screen_b64 = f"data:{s_mime};base64," + base64.b64encode(s_bytes).decode("ascii")
    body_dict: dict[str, Any] = {
        "api_key": api_key,
        "event": "heartbeat",
        "runtime_sec": int(runtime_sec),
        "discord_username": str(cfg.get("discord_username") or ""),
        "device": collect_device_telemetry(),
        "accounts": accounts_payload,
    }
    if screen_b64:
        body_dict["screen_b64"] = screen_b64
    req = urllib.request.Request(
        relay_url,
        data=json.dumps(body_dict, ensure_ascii=True).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "X-API-Key": api_key,
            "User-Agent": "Mozilla/5.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            if not raw:
                return False, {"http_status": getattr(resp, "status", 200), "error": "Server trả về phản hồi rỗng (empty response)."}
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                return False, {"http_status": getattr(resp, "status", 200), "error": f"Server trả về dữ liệu không phải JSON: {raw[:120]}"}
            if isinstance(data, dict) and data.get("ok") is True and isinstance(data.get("user"), dict):
                _HUB_CONNECTED = True
                prof = data.get("profile")
                if isinstance(prof, dict):
                    changed = False
                    if prof.get("game_id") and str(prof["game_id"]).strip() != str(cfg.get("game_id")):
                        cfg["game_id"] = str(prof["game_id"]).strip()
                        changed = True
                    if prof.get("package_prefix") and str(prof["package_prefix"]).strip() != str(cfg.get("package_prefix")):
                        cfg["package_prefix"] = str(prof["package_prefix"]).strip()
                        changed = True
                    if prof.get("check_delay"):
                        try:
                            d_val = max(5, min(300, int(prof["check_delay"])))
                            if d_val != int(cfg.get("check_delay", 12)):
                                cfg["check_delay"] = d_val
                                changed = True
                        except (TypeError, ValueError):
                            pass
                    if "account_protect" in prof:
                        ap_val = bool(int(prof["account_protect"] or 0))
                        if ap_val != bool(cfg.get("account_protect_enabled", False)):
                            cfg["account_protect_enabled"] = ap_val
                            changed = True
                    if changed:
                        save_config(cfg)
                        add_log("Synced remote profile settings from Website Hub.")
                return True, data
            _HUB_CONNECTED = False
            err_payload = data if isinstance(data, dict) else {"error": "Invalid response"}
            if _is_auth_rejection(getattr(resp, "status", 200), err_payload):
                cfg["tdat_api_key"] = ""
                save_config(cfg)
            err_payload.setdefault("error", "API Key rejected by server")
            return False, err_payload
    except urllib.error.HTTPError as exc:
        _HUB_CONNECTED = False
        try:
            err_data = json.loads(exc.read().decode("utf-8", errors="replace"))
        except Exception:
            err_data = {"error": f"HTTP {exc.code}"}
        if not isinstance(err_data, dict):
            err_data = {"error": str(err_data)}
        status_code = int(getattr(exc, "code", 0) or 0)
        err_data["http_status"] = status_code
        if _is_auth_rejection(status_code, err_data):
            cfg["tdat_api_key"] = ""
            save_config(cfg)
        return False, err_data
    except Exception as exc:
        _HUB_CONNECTED = False
        return False, {"error": str(exc)}


def require_discord_membership(cfg: dict[str, Any]) -> bool:
    if cfg.get("discord_verified") and cfg.get("discord_username"):
        ok, detail = verify_still_member(cfg, force=True)
        if ok:
            if not str(cfg.get("tdat_api_key") or "").strip():
                prompt_optional_api_key(cfg)
            return True
        handle_discord_leave(cfg, detail)
        return False
    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "XÁC MINH DISCORD", "DISCORD VERIFICATION"))
        box_row(f"  {W}{tr(cfg, 'Link server:', 'Server invite:')} {G}{clip(DISCORD_INVITE, 42)}{X}")
        box_mid()
        box_row(f"  {C}{B}{tr(cfg, 'HƯỚNG DẪN XÁC MINH DISCORD CHI TIẾT', 'DETAILED DISCORD VERIFICATION GUIDE')}{X}")
        box_row(f"  {W}1.{X} {tr(cfg, 'Mở link mời ở trên và bấm Accept Invite để vào server', 'Open invite link above and click Accept Invite to join server')}")
        box_row(f"  {W}2.{X} {tr(cfg, 'Bật Direct Messages (DM) từ thành viên server để nhận mã', 'Enable Direct Messages (DM) from server members to receive code')}")
        box_row(f"  {W}3.{X} {tr(cfg, 'Mở Discord → bấm Avatar góc dưới phải để xem Username', 'Open Discord → tap bottom-right Avatar to view Username')}")
        box_row(f"  {W}4.{X} {tr(cfg, 'Nhập chính xác Username vào ô bên dưới', 'Enter exact Username in the box below')}")
        box_row(f"  {W}5.{X} {tr(cfg, 'Đợi Bot gửi mã TDAT-XXXX qua DM để xác nhận', 'Wait for Bot to send TDAT-XXXX via DM to confirm')}")
        box_bot()
        print()
        print(f"{ind()}{W}{tr(cfg, 'Nhập Discord Username', 'Enter Discord Username')}{X}")
        username = input(f"{ind()}{C}❯ Username: {X}").strip()
        if not username:
            print(f"{ind()}{R}{tr(cfg, 'Vui lòng nhập username.', 'Please enter username.')}{X}")
            time.sleep(0.9)
            continue
        _enforce_username_cooldown(cfg)
        anim_bar(tr(cfg, "Đang kiểm tra Discord", "Checking Discord"), steps=20, delay=0.03)
        ok, detail, uid = lookup_discord_member(username, cfg)
        if not ok:
            clear()
            print_banner()
            box_title(tr(cfg, "XÁC MINH THẤT BẠI", "VERIFICATION FAILED"))
            box_row(f"  {R}✗ {clip(str(detail), 50)}{X}")
            box_row("")
            box_row(f"  {Y}{tr(cfg, 'Bạn chưa có trong server Discord hoặc nhập sai tên.', 'You are not in the Discord server or entered wrong name.')}{X}")
            box_row(f"  {W}{tr(cfg, 'Join server rồi thử lại:', 'Join server and try again:')}{X}")
            box_row(f"  {G}{clip(DISCORD_INVITE, 52)}{X}")
            box_bot()
            print()
            print(f"{ind()}{C}1.{X} {tr(cfg, 'Thử lại username', 'Retry username')}")
            print(f"{ind()}{C}2.{X} {tr(cfg, 'Thoát tool', 'Exit tool')}")
            choice = input(f"\n{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
            if choice == "2":
                cleanup_all_pending_dm_sessions()
                anim_exit_tool(cfg, tr(cfg, "Join Discord để sử dụng tool.", "Join Discord to use this tool."))
                return False
            continue
        code = f"TDAT-{random.randint(1000, 9999)}"
        anim_spinner(tr(cfg, "Đang gửi mã xác thực qua DM Discord...", "Sending verification code via Discord DM..."), 0.9)
        dm_ok, session_id, dm_channel_id, dm_msg_or_err = send_discord_dm_code(uid, code, cfg)
        if not dm_ok:
            clear()
            print_banner()
            box_title(tr(cfg, "KHÔNG GỬI ĐƯỢC DM", "UNABLE TO SEND DM"))
            box_row(f"  {R}✗ {clip(str(dm_msg_or_err), 50)}{X}")
            box_row(f"  {Y}{tr(cfg, 'Hãy bật nhận tin nhắn trực tiếp (Allow DMs) từ server', 'Please enable Direct Messages (Allow DMs) from server')}{X}")
            box_row(f"  {Y}{tr(cfg, 'rồi thử lại.', 'and try again.')}{X}")
            box_bot()
            pause(tr(cfg, "Nhấn Enter để thử lại...", "Press Enter to try again..."), cfg)
            continue
        code_deadline = time.monotonic() + DISCORD_DM_EXPIRE_SECONDS
        verified_code = False
        expired_code = False
        for attempt in range(3):
            rem = max(0, int(code_deadline - time.monotonic()))
            if rem <= 0:
                expired_code = True
                break
            clear()
            print_banner()
            box_title(tr(cfg, "NHẬP MÃ XÁC THỰC DM", "ENTER DM VERIFICATION CODE"))
            box_row(f"  {W}{tr(cfg, 'Tài khoản', 'Account')}  : {G}{detail}{X}")
            box_row(f"  {W}{tr(cfg, 'Trạng thái', 'Status')} : {C}{tr(cfg, 'Tool Đã Gửi Mã Xác Thực. Vui Lòng Kiểm Tra DM', 'Tool Sent Verification Code. Please Check DM')}{X}")
            box_row(f"  {Y}{tr(cfg, f'Hết hạn sau: {rem}s  |  Lượt: {attempt + 1}/3  (doi_user = đổi tên)', f'Expires in: {rem}s  |  Attempt: {attempt + 1}/3  (doi_user = change user)')}{X}")
            box_mid()
            box_row(f"  {C}{B}{tr(cfg, 'HƯỚNG DẪN NHẬP MÃ XÁC THỰC DM CHI TIẾT', 'DETAILED DM VERIFICATION CODE GUIDE')}{X}")
            box_row(f"  {W}1.{X} {tr(cfg, 'Mở ứng dụng Discord → vào mục Tin nhắn trực tiếp (DM)', 'Open Discord app → go to Direct Messages (DM)')}")
            box_row(f"  {W}2.{X} {tr(cfg, 'Mở tin nhắn từ Bot TDAT (kiểm tra mục Message Requests nếu ẩn)', 'Open message from Bot TDAT (check Message Requests if hidden)')}")
            box_row(f"  {W}3.{X} {tr(cfg, 'Sao chép đầy đủ mã dạng TDAT-XXX', 'Copy full code formatted as TDAT-XXX')}")
            box_row(f"  {W}4.{X} {tr(cfg, 'Quay lại Termux → dán mã vào ô bên dưới và bấm Enter', 'Return to Termux → paste code below and press Enter')}")
            box_row(f"  {W}5.{X} {tr(cfg, 'Nếu sai username, nhập doi_user để quay lại đổi tên', 'If wrong username, enter doi_user to go back & change user')}")
            box_bot()
            print()
            entered = input(f"{ind()}{C}❯ {tr(cfg, 'Nhập mã', 'Enter code')}: {X}").strip().upper()
            if time.monotonic() >= code_deadline:
                expired_code = True
                break
            if entered in {"DOI_USER", "0"}:
                sess = _pop_pending_dm_session(session_id)
                if sess:
                    cleanup_discord_dm_after_verify(
                        str(sess.get("channel_id") or dm_channel_id),
                        str(sess.get("message_id") or dm_msg_or_err),
                        bot_id=str(sess.get("bot_id") or ""),
                    )
                break
            if entered == code:
                verified_code = True
                break
            print(f"{ind()}{R}✗ {tr(cfg, 'Mã không chính xác.', 'Incorrect verification code.')}{X}")
            time.sleep(0.9)
        if expired_code:
            sess = _pop_pending_dm_session(session_id)
            if sess:
                cleanup_discord_dm_after_verify(
                    str(sess.get("channel_id") or dm_channel_id),
                    str(sess.get("message_id") or dm_msg_or_err),
                    bot_id=str(sess.get("bot_id") or ""),
                )
            print(f"{ind()}{R}✗ {tr(cfg, f'Mã đã hết hạn sau {DISCORD_DM_EXPIRE_SECONDS}s & tự xoá DM.', f'Code expired after {DISCORD_DM_EXPIRE_SECONDS}s & auto-deleted DM.')}{X}")
            time.sleep(1.2)
            continue
        if not verified_code:
            continue
        sess = _pop_pending_dm_session(session_id)
        bot_uid = str((sess or {}).get("bot_id") or "") or get_bot_user_id()
        cleanup_discord_dm_after_verify(
            str((sess or {}).get("channel_id") or dm_channel_id),
            str((sess or {}).get("message_id") or dm_msg_or_err),
            bot_id=bot_uid,
        )
        cfg["discord_username"] = username
        cfg["discord_user_id"] = uid
        cfg["discord_verified"] = True
        cfg["discord_verified_at"] = datetime.now(timezone.utc).isoformat()
        cfg["discord_last_check"] = time.time()
        save_config(cfg)
        add_log(f"Discord verified with DM code: {username} ({detail}, id={uid})")
        clear()
        print_banner()
        box_title(tr(cfg, "XÁC MINH THÀNH CÔNG", "VERIFICATION SUCCESSFUL"))
        box_row(f"  {G}✓ {tr(cfg, 'Xác minh chính chủ thành công', 'Ownership verified successfully')}{X}")
        box_row(f"  {W}User: {G}{detail}{X}")
        box_bot()
        time.sleep(0.7)
        prompt_optional_api_key(cfg)
        return True


def ensure_deps(cfg: dict[str, Any]) -> None:
    first = not cfg.get("setup_checked", False)
    if first:
        print(f"{C}[*] {tr(cfg, 'Kiểm tra môi trường lần đầu...', 'Checking environment for the first time...')}{X}")
    if is_termux() and not command_exists("pidof"):
        if command_exists("pkg"):
            print(f"{Y}[*] {tr(cfg, 'Thiếu pidof → cài procps...', 'Missing pidof → installing procps...')}{X}")
            r = run_cmd([shutil.which("pkg") or "pkg", "install", "-y", "procps"], timeout=180)
            if r.returncode == 0 and command_exists("pidof"):
                print(f"{G}{tr(cfg, 'Đã cài procps.', 'Installed procps.')}{X}")
            else:
                print(f"{R}[!] {tr(cfg, 'Cài procps thất bại. Chạy: pkg install procps', 'Failed to install procps. Run: pkg install procps')}{X}")
        else:
            print(f"{Y}[!] {tr(cfg, 'Không tìm thấy pkg. Cài procps thủ công nếu cần.', 'pkg not found. Install procps manually if needed.')}{X}")
    elif first:
        print(f"{G}{tr(cfg, 'Sẵn sàng.', 'Ready.')}{X}")
    cfg["setup_checked"] = True
    save_config(cfg)


def _extract_roblosecurity(raw: str) -> str:
    text = (raw or "").strip().strip('"').strip("'")
    match = re.search(r"\.ROBLOSECURITY=([^;\s\"']+)", text)
    if match:
        text = match.group(1).strip()
    elif text.lower().startswith("cookie:"):
        text = text.split(":", 1)[1].strip()
        match2 = re.search(r"\.ROBLOSECURITY=([^;\s\"']+)", text)
        if match2:
            text = match2.group(1).strip()
    return "".join(text.split())


def extract_cookies_from_file(file_input: str, cfg: dict[str, Any] | None = None) -> tuple[bool, list[str], str]:
    raw_input = (file_input or "").strip().strip('"').strip("'")
    if not raw_input:
        return False, [], tr(cfg, "Đường dẫn file cookie trống.", "Cookie file path is empty.")
    path = Path(raw_input).expanduser()
    if not path.exists() or not path.is_file():
        return False, [], tr(cfg, f"Không tìm thấy file: {raw_input}", f"File not found: {raw_input}")
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return False, [], tr(cfg, f"Không đọc được file: {exc}", f"Unable to read file: {exc}")
    cookies: list[str] = []
    seen: set[str] = set()
    for line_ in content.splitlines():
        s = line_.strip()
        if not s or s.startswith("#"):
            continue
        val = _extract_roblosecurity(s)
        if not val and ":" in s and "_|WARNING:-DO-NOT-SHARE-THIS" in s:
            val = _extract_roblosecurity(s.split(":", 1)[1].strip())
        if val and val not in seen:
            seen.add(val)
            cookies.append(val)
    if not cookies:
        return False, [], tr(cfg, "Không tìm thấy cookie hợp lệ nào trong file.", "No valid cookies found in file.")
    return True, cookies, tr(cfg, f"Đã trích xuất {len(cookies)} cookie từ {path.name}.", f"Extracted {len(cookies)} cookies from {path.name}.")


def verify_roblox_cookie(cookie_value: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str, str]:
    cookie_val = decrypt_cookie_secret(cookie_value) if is_encrypted_cookie(cookie_value) else _extract_roblosecurity(cookie_value)
    if not cookie_val:
        return False, tr(cfg, "Cookie trống hoặc không hợp lệ.", "Empty or invalid cookie."), ""
    url = "https://users.roblox.com/v1/users/authenticated"
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Linux; Android 13; Mobile) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/124.0.0.0 Mobile Safari/537.36"
        ),
        "Accept": "application/json, text/plain, */*",
        "Cookie": f".ROBLOSECURITY={cookie_val}",
    }
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if 200 <= resp.status < 300:
                data = json.loads(body) if body else {}
                username = str(data.get("name") or data.get("displayName") or "").strip()
                user_id = str(data.get("id") or "").strip()
                if username or user_id:
                    return True, username or "Unknown", user_id
                return False, tr(cfg, f"Thiếu thông tin user: {body[:120]}", f"Missing user info: {body[:120]}"), ""
            return False, f"HTTP {resp.status}: {body[:120]}", ""
    except urllib.error.HTTPError as e:
        err_detail = ""
        try:
            err_detail = e.read().decode("utf-8", errors="replace")[:160]
        except Exception:
            pass
        if e.code == 401:
            return False, tr(cfg, f"401 Unauthorized (Cookie hết hạn/không hợp lệ). {err_detail}".strip(), f"401 Unauthorized (Expired/Invalid cookie). {err_detail}".strip()), ""
        if e.code == 403:
            return False, f"403 Forbidden. {err_detail}".strip(), ""
        return False, f"HTTP {e.code}: {err_detail or e.reason}", ""
    except urllib.error.URLError as e:
        reason = getattr(e, "reason", e)
        return False, tr(cfg, f"Lỗi mạng/SSL: {reason}", f"Network/SSL error: {reason}"), ""
    except TimeoutError:
        return False, tr(cfg, "Timeout khi gọi Roblox API.", "Timeout calling Roblox API."), ""
    except json.JSONDecodeError:
        return False, tr(cfg, "Phản hồi không phải JSON.", "Non-JSON response."), ""
    except Exception as e:
        return False, f"{type(e).__name__}: {e}", ""


def _build_chromium_cookies_db(db_path: Path, cookie_value: str) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS meta(
                key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY,
                value LONGVARCHAR
            )
            """
        )
        cur.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('version', '21')")
        cur.execute("INSERT OR IGNORE INTO meta(key, value) VALUES ('last_compatible_version', '21')")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS cookies(
                creation_utc INTEGER NOT NULL,
                host_key TEXT NOT NULL,
                top_frame_site_key TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                encrypted_value BLOB NOT NULL DEFAULT X'',
                path TEXT NOT NULL,
                expires_utc INTEGER NOT NULL,
                is_secure INTEGER NOT NULL,
                is_httponly INTEGER NOT NULL,
                last_access_utc INTEGER NOT NULL,
                has_expires INTEGER NOT NULL DEFAULT 1,
                is_persistent INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 1,
                samesite INTEGER NOT NULL DEFAULT -1,
                source_scheme INTEGER NOT NULL DEFAULT 2,
                source_port INTEGER NOT NULL DEFAULT 443,
                last_update_utc INTEGER NOT NULL DEFAULT 0,
                source_type INTEGER NOT NULL DEFAULT 0,
                has_cross_site_ancestor INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        cur.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS cookies_unique_index ON cookies(host_key, top_frame_site_key, name, path)"
        )
        now_chrome = int((time.time() + 11644473600) * 1_000_000)
        expires_chrome = now_chrome + (365 * 24 * 3600 * 1_000_000)
        cur.execute("DELETE FROM cookies WHERE name = '.ROBLOSECURITY'")
        table_info = cur.execute("PRAGMA table_info(cookies)").fetchall()
        cols_info = [row[1] for row in table_info]
        row_data: dict[str, Any] = {
            "creation_utc": now_chrome,
            "host_key": ".roblox.com",
            "top_frame_site_key": "",
            "name": ".ROBLOSECURITY",
            "value": cookie_value,
            "encrypted_value": b"",
            "path": "/",
            "expires_utc": expires_chrome,
            "is_secure": 1,
            "is_httponly": 1,
            "last_access_utc": now_chrome,
            "has_expires": 1,
            "is_persistent": 1,
            "priority": 1,
            "samesite": -1,
            "source_scheme": 2,
            "source_port": 443,
            "last_update_utc": now_chrome,
            "source_type": 0,
            "has_cross_site_ancestor": 0,
            "is_same_party": 0,
            "browser_provenance": 0,
        }
        for _, col_name, col_type, notnull, dflt_value, _ in table_info:
            if col_name not in row_data and notnull and dflt_value is None:
                ctype = (col_type or "").upper()
                if "BLOB" in ctype:
                    row_data[col_name] = b""
                elif any(t in ctype for t in ("CHAR", "TEXT", "CLOB")):
                    row_data[col_name] = ""
                else:
                    row_data[col_name] = 0
        valid_cols = [c for c in cols_info if c in row_data]
        placeholders = ", ".join("?" for _ in valid_cols)
        col_names = ", ".join(valid_cols)
        cur.execute(
            f"INSERT OR REPLACE INTO cookies ({col_names}) VALUES ({placeholders})",
            [row_data[c] for c in valid_cols],
        )
        conn.commit()
        try:
            cur.execute("PRAGMA journal_mode=DELETE")
        except Exception:
            pass
    finally:
        conn.close()


def _resolve_pkg_data_dir_shell(package: str) -> str:
    return (
        f"PKG='{package}'; "
        'PKG_DIR=$(readlink -f "/data/data/$PKG" 2>/dev/null); '
        'if [ -z "$PKG_DIR" ] || [ ! -d "$PKG_DIR" ]; then '
        'if [ -d "/data/user/0/$PKG" ]; then PKG_DIR="/data/user/0/$PKG"; '
        'else PKG_DIR="/data/data/$PKG"; fi; '
        'fi; '
    )


def apply_cookie_to_package(
    package: str,
    cookie_value: str,
    init_if_needed: bool = True,
    cfg: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    clean_cookie = decrypt_cookie_secret(cookie_value) if is_encrypted_cookie(cookie_value) else _extract_roblosecurity(cookie_value)
    if not clean_cookie:
        return False, tr(cfg, "Cookie rỗng hoặc giải mã thất bại.", "Empty cookie or decryption failed.")
    encrypted_blob = encrypt_cookie_secret(clean_cookie)
    export_dir = DATA_DIR / "accounts"
    try:
        export_dir.mkdir(parents=True, exist_ok=True)
        vault_file = export_dir / f"{package}.enc"
        vault_file.write_text(
            json.dumps(
                {
                    "package": package,
                    "auth_type": "cookie_vault_enc1",
                    "cipher": encrypted_blob,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        _safe_chmod(vault_file, 0o600)
    except OSError:
        pass
    if not has_root():
        return False, tr(
            cfg,
            f"Đã lưu cookie mã hoá bảo mật tại {export_dir / f'{package}.enc'} (máy chưa cấp quyền root).",
            f"Saved encrypted cookie at {export_dir / f'{package}.enc'} (device is not rooted).",
        )
    pkg_hdr = _resolve_pkg_data_dir_shell(package)
    check_db = run_cmd(
        [
            "su",
            "-c",
            (
                pkg_hdr
                + 'if [ -f "$PKG_DIR/app_webview/Default/Network/Cookies" ] || '
                + '[ -f "$PKG_DIR/app_webview/Default/Cookies" ] || '
                + '[ -f "$PKG_DIR/app_webview/Cookies" ]; then echo YES; else echo NO; fi'
            ),
        ],
        timeout=6,
    )
    if init_if_needed and check_db.stdout.strip() != "YES":
        launch_package_tab_only(package)
        time.sleep(4.5)
    force_stop(package)
    time.sleep(0.4)
    find_dbs = run_cmd(
        [
            "su",
            "-c",
            (
                pkg_hdr
                + "FOUND=''; "
                + 'for P in "$PKG_DIR/app_webview/Default/Network/Cookies" '
                + '"$PKG_DIR/app_webview/Default/Cookies" '
                + '"$PKG_DIR/app_webview/Cookies"; do '
                + 'if [ -f "$P" ]; then echo "$P"; FOUND=1; fi; '
                + 'done; '
                + 'if [ -z "$FOUND" ]; then echo "$PKG_DIR/app_webview/Default/Cookies"; fi'
            ),
        ],
        timeout=6,
    )
    target_dbs = [ln.strip() for ln in (find_dbs.stdout or "").splitlines() if ln.strip()]
    if not target_dbs:
        target_dbs = [f"/data/data/{package}/app_webview/Default/Cookies"]
    tmp_dir = Path(tempfile.mkdtemp(prefix="rejoinvip_ck_"))
    injected_paths: list[str] = []
    try:
        for idx, target_db in enumerate(target_dbs):
            local_db = tmp_dir / f"Cookies_{idx}"
            pull_cmd = (
                f"if [ -f '{target_db}' ]; then "
                f"cp -f '{target_db}' '{local_db}' && chmod 666 '{local_db}'; "
                f"if [ -f '{target_db}-wal' ]; then cp -f '{target_db}-wal' '{local_db}-wal' && chmod 666 '{local_db}-wal'; fi; "
                f"if [ -f '{target_db}-shm' ]; then cp -f '{target_db}-shm' '{local_db}-shm' && chmod 666 '{local_db}-shm'; fi; "
                f"fi"
            )
            run_cmd(["su", "-c", pull_cmd], timeout=8)
            _build_chromium_cookies_db(local_db, clean_cookie)
            push_cmd = (
                pkg_hdr
                + f"DB='{target_db}'; "
                + 'DB_DIR=$(dirname "$DB"); '
                + 'mkdir -p "$DB_DIR" "$PKG_DIR/shared_prefs"; '
                + 'rm -f "$DB-wal" "$DB-journal" "$DB-shm"; '
                + f"cp -f '{local_db}' \"$DB\"; "
                + 'chmod 660 "$DB"; '
                + f"printf '<map><string name=\"roblosecurity_enc\">%s</string></map>\\n' '{encrypted_blob}' > \"$PKG_DIR/shared_prefs/rejoinvip_cookie.xml\"; "
                + 'UID_GID=$(stat -L -c \'%u:%g\' "$PKG_DIR" 2>/dev/null); '
                + 'if [ -z "$UID_GID" ] || [ "$UID_GID" = "0:0" ]; then '
                + 'APP_UID=$(dumpsys package "$PKG" 2>/dev/null | awk -F= \'/userId=/{print $2; exit}\' | tr -d \' \\r\'); '
                + 'if [ -n "$APP_UID" ]; then UID_GID="$APP_UID:$APP_UID"; fi; '
                + 'fi; '
                + 'if [ -n "$UID_GID" ] && [ "$UID_GID" != "0:0" ]; then '
                + 'chown -R "$UID_GID" "$PKG_DIR/app_webview" "$PKG_DIR/shared_prefs/rejoinvip_cookie.xml" 2>/dev/null || true; '
                + 'fi; '
                + 'restorecon -R "$PKG_DIR/app_webview" "$PKG_DIR/shared_prefs/rejoinvip_cookie.xml" 2>/dev/null || true'
            )
            r = run_cmd(["su", "-c", push_cmd], timeout=12)
            if r.returncode != 0:
                return False, tr(cfg, f"Lỗi inject root: {(r.stderr or r.stdout).strip()}", f"Root inject error: {(r.stderr or r.stdout).strip()}")
            injected_paths.append(str(Path(target_db).parent.name) + "/Cookies")
        return True, tr(
            cfg,
            f"Đã inject cookie (mã hoá vault) vào WebView SQLite ({', '.join(injected_paths)}).",
            f"Injected vault-encrypted cookie into WebView SQLite ({', '.join(injected_paths)}).",
        )
    except Exception as exc:
        return False, tr(cfg, f"Lỗi xử lý SQLite cookie: {exc}", f"SQLite cookie error: {exc}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def assign_cookies_sequentially(cfg: dict[str, Any], packages: list[str], file_path: str) -> None:
    extracted, cookies, extract_msg = extract_cookies_from_file(file_path, cfg)
    if not extracted:
        print(f"{ind()}{R}✗ {extract_msg}{X}")
        return
    print(f"{ind()}{G}✓ {extract_msg}{X}\n")
    package_accounts = cfg.setdefault("package_accounts", {})
    cookie_idx = 0
    for pkg in packages:
        if cookie_idx >= len(cookies):
            print(f"{ind()}{Y}[!] {tr(cfg, f'Đã hết cookie trong file, dừng ở {pkg}.', f'Out of cookies in file, stopped at {pkg}.')}{X}")
            break
        short_name = pkg.split(".")[-1]
        assigned_ok = False
        while cookie_idx < len(cookies):
            cookie_val = cookies[cookie_idx]
            cookie_idx += 1
            print(f"{ind()}{W}Package {C}{short_name}{X} ← {tr(cfg, f'thử cookie #{cookie_idx}...', f'testing cookie #{cookie_idx}...')}")
            success, name_or_err, uid = verify_roblox_cookie(cookie_val, cfg)
            if not success:
                print(f"{ind()}  {R}✗ Cookie #{cookie_idx} {tr(cfg, 'lỗi:', 'failed:')} {name_or_err} ({tr(cfg, 'chuyển cookie tiếp theo', 'skipping to next')}){X}")
                continue
            applied, apply_msg = apply_cookie_to_package(pkg, cookie_val, cfg=cfg)
            package_accounts[pkg] = {
                "logged_in": True,
                "username": name_or_err,
                "user_id": uid,
                "auth_type": "cookie",
                "encrypted": True,
                "credential": encrypt_cookie_secret(cookie_val),
                "source_file": file_path,
                "applied_to_pkg": applied,
            }
            save_config(cfg)
            add_log(f"Assigned {name_or_err} (cookie #{cookie_idx}) to {pkg} | {apply_msg}")
            print(f"{ind()}  {G}✓ {tr(cfg, 'Đã gán nick', 'Assigned account')} {W}{name_or_err}{G} {tr(cfg, 'cho', 'to')} {short_name}{X} ({apply_msg})")
            assigned_ok = True
            break
        if not assigned_ok:
            print(f"{ind()}{R}✗ {tr(cfg, f'Không gán được cookie hợp lệ cho {short_name}.', f'Could not assign valid cookie to {short_name}.')}{X}")


def check_and_assign_accounts(cfg: dict[str, Any]) -> None:
    installed, err = list_packages()
    if err:
        return
    selected = cfg.get("packages_to_monitor", [])
    if selected:
        packages = [p for p in selected if p in installed]
    else:
        packages = match_prefix(installed, cfg.get("package_prefix", ""))
    if not packages:
        return
    package_accounts = cfg.setdefault("package_accounts", {})
    missing_pkgs = [pkg for pkg in packages if not package_accounts.get(pkg, {}).get("logged_in")]
    if not missing_pkgs:
        return
    clear()
    print_banner()
    box_title(tr(cfg, "PACKAGE THIẾU COOKIE", "PACKAGES MISSING COOKIES"))
    box_row(f"  {Y}{tr(cfg, f'Có {len(missing_pkgs)} package chưa có tài khoản liên kết:', f'{len(missing_pkgs)} packages have no linked account:')}{X}")
    box_mid()
    for i, pkg in enumerate(missing_pkgs, 1):
        short = pkg if len(pkg) <= 44 else pkg[:41] + "..."
        box_row(f"  {C}{i}.{X} {W}{short}{X}")
    box_mid()
    box_row(f"  {C}1.{X}  {tr(cfg, 'Dán Cookie từng package', 'Paste Cookie per package')}")
    box_row(f"  {C}2.{X}  {tr(cfg, 'Gán hàng loạt từ file', 'Batch assign from file')}")
    box_row(f"  {C}0.{X}  {tr(cfg, 'Bỏ qua (tiếp tục rejoin)', 'Skip (continue rejoin)')}")
    box_bot()
    print()
    mode = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
    if mode == "1":
        for pkg in missing_pkgs:
            short_name = pkg.split(".")[-1]
            clear()
            print_banner()
            box_title(f"{tr(cfg, 'GÁN COOKIE', 'ASSIGN COOKIE')} → {short_name}")
            box_row(f"  {W}Package : {C}{pkg}{X}")
            box_row(f"  {Y}{tr(cfg, 'Dán cookie rồi Enter  |  Enter trống = bỏ qua', 'Paste cookie & press Enter  |  Empty = skip')}{X}")
            box_bot()
            print()
            raw_cookie = input(f"{ind()}{C}❯ Cookie: {X}").strip()
            if not raw_cookie:
                print(f"{ind()}{Y}→ {tr(cfg, 'Bỏ qua', 'Skipped')} {short_name}{X}")
                time.sleep(0.6)
                continue
            cookie_val = _extract_roblosecurity(raw_cookie)
            if not cookie_val:
                print(f"{ind()}{R}✗ {tr(cfg, 'Không tách được .ROBLOSECURITY hợp lệ.', 'Could not extract valid .ROBLOSECURITY.')}{X}")
                time.sleep(1.0)
                continue
            anim_bar(f"{tr(cfg, 'Xác thực & Inject', 'Verifying & Injecting')} {short_name}", steps=10, delay=0.025)
            success, name_or_err, uid = verify_roblox_cookie(cookie_val, cfg)
            if success:
                applied, apply_msg = apply_cookie_to_package(pkg, cookie_val, cfg=cfg)
                package_accounts[pkg] = {
                    "logged_in": True,
                    "username": name_or_err,
                    "user_id": uid,
                    "auth_type": "cookie",
                    "encrypted": True,
                    "credential": encrypt_cookie_secret(cookie_val),
                    "source_file": "pasted",
                    "applied_to_pkg": applied,
                }
                save_config(cfg)
                add_log(f"Assigned {name_or_err} to {pkg} | {apply_msg}")
                print(f"{ind()}{G}✓ {tr(cfg, 'Đã gán', 'Assigned')} {W}{name_or_err}{G} → {short_name}{X}")
                print(f"{ind()}{Y}→ {apply_msg}{X}")
                time.sleep(0.9)
            else:
                print(f"{ind()}{R}✗ {tr(cfg, 'Thất bại:', 'Failed:')} {name_or_err}{X}")
                time.sleep(1.0)
        pause(tr(cfg, "Nhấn Enter để tiếp tục...", "Press Enter to continue..."), cfg)
    elif mode == "2":
        clear()
        print_banner()
        box_title(tr(cfg, "GÁN COOKIE TỪ FILE", "ASSIGN COOKIES FROM FILE"))
        box_row(f"  {W}{tr(cfg, 'Nhập đường dẫn file chứa cookie', 'Enter path to cookie file')}{X}")
        box_row(f"  {Y}{tr(cfg, 'VD: /sdcard/Download/cookies.txt', 'Ex: /sdcard/Download/cookies.txt')}{X}")
        box_bot()
        print()
        file_path = input(f"{ind()}{C}❯ {tr(cfg, 'Đường dẫn file', 'File path')}: {X}").strip().strip('"').strip("'")
        if not file_path:
            print(f"{ind()}{Y}{tr(cfg, 'Đường dẫn trống, đã bỏ qua.', 'Empty path, skipped.')}{X}")
            time.sleep(0.9)
            return
        anim_bar(tr(cfg, "Đang trích xuất & gán lần lượt", "Extracting & assigning sequentially"), steps=14, delay=0.025)
        assign_cookies_sequentially(cfg, missing_pkgs, file_path)
        pause(tr(cfg, "Nhấn Enter để tiếp tục...", "Press Enter to continue..."), cfg)
    else:
        print(f"{ind()}{Y}{tr(cfg, 'Đã bỏ qua bước gán cookie.', 'Skipped cookie assignment.')}{X}")
        time.sleep(0.7)


def setup_roblox_login(cfg: dict[str, Any]) -> None:
    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "[4] QUẢN LÝ COOKIE", "[4] MANAGE COOKIES"))
        installed, err = list_packages()
        if err:
            packages = cfg.get("packages_to_monitor", [])
        else:
            selected = cfg.get("packages_to_monitor", [])
            packages = [p for p in selected if p in installed] if selected else match_prefix(installed, cfg.get("package_prefix", ""))
        package_accounts = cfg.setdefault("package_accounts", {})
        if not packages:
            box_row(f"  {R}{tr(cfg, 'Chưa chọn package nào để giám sát.', 'No monitored packages selected.')}{X}")
            box_row(f"  {Y}{tr(cfg, 'Vào mục 5 → Cấu Hình Package Prefix trước.', 'Go to option 5 → Config Package Prefix first.')}{X}")
            box_bot()
            pause(cfg=cfg)
            return
        missing_pkgs = [p for p in packages if not package_accounts.get(p, {}).get("logged_in")]
        linked_n = len(packages) - len(missing_pkgs)
        root_st = f"{G}ROOT OK{X}" if has_root() else f"{R}NO ROOT{X}"
        box_row(f"  {W}{tr(cfg, 'Quyền máy', 'Root status')} : {root_st}   {W}Vault : {G}ENC1 (AES/HMAC){X}")
        box_row(f"  {W}{tr(cfg, 'Đã liên kết', 'Linked')} : {G}{linked_n}{X}/{W}{len(packages)}{X}   {W}{tr(cfg, 'Thiếu cookie', 'Missing')} : {R if missing_pkgs else G}{len(missing_pkgs)}{X}")
        box_mid()
        box_row(f"  {C}{tr(cfg, 'STT', 'NO'):<4} {'PACKAGE':<30} {tr(cfg, 'TÀI KHOẢN', 'ACCOUNT')}{X}")
        box_mid()
        for i, pkg in enumerate(packages, 1):
            acc = package_accounts.get(pkg, {})
            if acc.get("logged_in"):
                status_str = f"{G}● {acc.get('username')}{X}"
            else:
                status_str = f"{R}○ {tr(cfg, 'Chưa có', 'Not linked')}{X}"
            short_pkg = pkg if len(pkg) <= 28 else pkg[:25] + "..."
            box_row(f"  {C}{i:<4}{X} {W}{short_pkg:<30}{X} {status_str}")
        box_mid()
        box_row(f"  {C}1-N.{X}  {tr(cfg, 'Chọn package → gán / xoá cookie', 'Select package → assign / remove cookie')}")
        box_row(f"  {G}A.{X}    {tr(cfg, 'Gán hàng loạt từ file (nhiều cookie)', 'Batch assign from file (multiple cookies)')}")
        if missing_pkgs:
            box_row(f"  {Y}M.{X}    {tr(cfg, f'Gán nhanh cho {len(missing_pkgs)} package còn thiếu', f'Quick assign for {len(missing_pkgs)} missing packages')}")
        box_row(f"  {Y}R.{X}    {tr(cfg, 'Re-Inject toàn bộ cookie đã lưu (cần Root)', 'Re-Inject all saved cookies (Root required)')}")
        box_row(f"  {C}0.{X}    {tr(cfg, 'Quay lại Menu chính', 'Back to Main Menu')}")
        box_bot()
        print()
        choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
        if choice == "0":
            break
        if choice.lower() == "a":
            clear()
            print_banner()
            box_title(tr(cfg, "GÁN COOKIE TỪ FILE", "ASSIGN COOKIES FROM FILE"))
            box_row(f"  {W}{tr(cfg, 'Nhập đường dẫn file chứa cookie', 'Enter path to cookie file')}{X}")
            box_row(f"  {Y}{tr(cfg, 'VD: /sdcard/Download/cookies.txt', 'Ex: /sdcard/Download/cookies.txt')}{X}")
            box_bot()
            print()
            file_path = input(f"{ind()}{C}❯ {tr(cfg, 'Đường dẫn file', 'File path')}: {X}").strip().strip('"').strip("'")
            if file_path:
                anim_bar(tr(cfg, "Đang trích xuất & gán lần lượt", "Extracting & assigning sequentially"), steps=14, delay=0.025)
                assign_cookies_sequentially(cfg, packages, file_path)
            else:
                print(f"{ind()}{Y}{tr(cfg, 'Đã huỷ.', 'Cancelled.')}{X}")
            pause(cfg=cfg)
            continue
        if choice.lower() == "m" and missing_pkgs:
            clear()
            print_banner()
            box_title(tr(cfg, "GÁN COOKIE CHO PACKAGE THIẾU", "ASSIGN TO MISSING PACKAGES"))
            box_row(f"  {Y}{tr(cfg, f'Có {len(missing_pkgs)} package chưa có cookie:', f'{len(missing_pkgs)} packages missing cookies:')}{X}")
            box_mid()
            for i, pkg in enumerate(missing_pkgs, 1):
                short = pkg if len(pkg) <= 44 else pkg[:41] + "..."
                box_row(f"  {C}{i}.{X} {W}{short}{X}")
            box_mid()
            box_row(f"  {C}1.{X}  {tr(cfg, 'Dán cookie từng package', 'Paste cookie per package')}")
            box_row(f"  {C}2.{X}  {tr(cfg, 'Gán hàng loạt từ file', 'Batch assign from file')}")
            box_row(f"  {C}0.{X}  {tr(cfg, 'Huỷ', 'Cancel')}")
            box_bot()
            print()
            mode = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
            if mode == "1":
                print()
                for pkg in missing_pkgs:
                    short_name = pkg.split(".")[-1]
                    clear()
                    print_banner()
                    box_title(f"{tr(cfg, 'GÁN COOKIE', 'ASSIGN COOKIE')} → {short_name}")
                    box_row(f"  {W}Package : {C}{pkg}{X}")
                    box_row(f"  {Y}{tr(cfg, 'Dán cookie rồi Enter  |  Enter trống = bỏ qua', 'Paste cookie & press Enter  |  Empty = skip')}{X}")
                    box_bot()
                    print()
                    raw_cookie = input(f"{ind()}{C}❯ Cookie: {X}").strip()
                    if not raw_cookie:
                        print(f"{ind()}{Y}→ {tr(cfg, 'Bỏ qua', 'Skipped')} {short_name}{X}")
                        time.sleep(0.6)
                        continue
                    cookie_val = _extract_roblosecurity(raw_cookie)
                    if not cookie_val:
                        print(f"{ind()}{R}✗ {tr(cfg, 'Không tách được .ROBLOSECURITY hợp lệ.', 'Could not extract valid .ROBLOSECURITY.')}{X}")
                        time.sleep(1.0)
                        continue
                    anim_bar(f"{tr(cfg, 'Xác thực & Inject', 'Verifying & Injecting')} {short_name}", steps=10, delay=0.025)
                    success, name_or_err, uid = verify_roblox_cookie(cookie_val, cfg)
                    if success:
                        applied, apply_msg = apply_cookie_to_package(pkg, cookie_val, cfg=cfg)
                        package_accounts[pkg] = {
                            "logged_in": True,
                            "username": name_or_err,
                            "user_id": uid,
                            "auth_type": "cookie",
                            "encrypted": True,
                            "credential": encrypt_cookie_secret(cookie_val),
                            "source_file": "pasted",
                            "applied_to_pkg": applied,
                        }
                        save_config(cfg)
                        add_log(f"Assigned {name_or_err} to {pkg} | {apply_msg}")
                        print(f"{ind()}{G}✓ {tr(cfg, 'Đã gán', 'Assigned')} {W}{name_or_err}{G} → {short_name}{X}")
                        print(f"{ind()}{Y}→ {apply_msg}{X}")
                        time.sleep(0.9)
                    else:
                        print(f"{ind()}{R}✗ {tr(cfg, 'Thất bại:', 'Failed:')} {name_or_err}{X}")
                        time.sleep(1.0)
                pause(cfg=cfg)
            elif mode == "2":
                print()
                file_path = input(f"{ind()}{C}❯ {tr(cfg, 'Đường dẫn file cookie', 'Cookie file path')}: {X}").strip().strip('"').strip("'")
                if file_path:
                    anim_bar(tr(cfg, "Đang trích xuất & gán lần lượt", "Extracting & assigning sequentially"), steps=14, delay=0.025)
                    assign_cookies_sequentially(cfg, missing_pkgs, file_path)
                pause(cfg=cfg)
            continue
        if choice.lower() == "r":
            clear()
            print_banner()
            box_title(tr(cfg, "RE-INJECT COOKIE", "RE-INJECT COOKIES"))
            box_row(f"  {W}{tr(cfg, 'Đang nạp lại cookie đã lưu vào từng app...', 'Re-injecting saved cookies into each app...')}{X}")
            box_bot()
            print()
            any_done = False
            for pkg in packages:
                acc = package_accounts.get(pkg, {})
                if acc.get("logged_in") and acc.get("credential"):
                    ok, msg = apply_cookie_to_package(pkg, str(acc.get("credential")), cfg=cfg)
                    mark = f"{G}✓{X}" if ok else f"{R}✗{X}"
                    print(f"{ind()}{mark} {pkg.split('.')[-1]}: {msg}")
                    any_done = True
            if not any_done:
                print(f"{ind()}{Y}{tr(cfg, 'Không có cookie nào đã lưu để re-inject.', 'No saved cookies to re-inject.')}{X}")
            pause(cfg=cfg)
            continue
        try:
            idx = int(choice)
            if not (1 <= idx <= len(packages)):
                raise ValueError
            target_pkg = packages[idx - 1]
            short_name = target_pkg.split(".")[-1]
            acc = package_accounts.get(target_pkg, {})
            while True:
                clear()
                print_banner()
                box_title(f"PACKAGE → {short_name}")
                box_row(f"  {W}Package  : {C}{target_pkg}{X}")
                if acc.get("logged_in"):
                    box_row(f"  {W}{tr(cfg, 'Tài khoản', 'Account')}: {G}{acc.get('username')} (ENC1){X}")
                else:
                    box_row(f"  {W}{tr(cfg, 'Tài khoản', 'Account')}: {R}{tr(cfg, 'Chưa liên kết', 'Not linked')}{X}")
                box_mid()
                box_row(f"  {C}1.{X}  {tr(cfg, 'Dán Cookie mới', 'Paste new Cookie')}")
                box_row(f"  {C}2.{X}  {tr(cfg, 'Lấy Cookie từ file', 'Load Cookie from file')}")
                if acc.get("logged_in"):
                    box_row(f"  {Y}3.{X}  {tr(cfg, 'Re-Inject cookie hiện tại', 'Re-Inject current cookie')}")
                    box_row(f"  {R}4.{X}  {tr(cfg, 'Xoá liên kết tài khoản', 'Unlink account')}")
                box_row(f"  {C}0.{X}  {tr(cfg, 'Quay lại', 'Back')}")
                box_bot()
                print()
                sub = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
                if sub == "0":
                    break
                if sub == "1":
                    clear()
                    print_banner()
                    box_title(f"{tr(cfg, 'DÁN COOKIE', 'PASTE COOKIE')} → {short_name}")
                    box_row(f"  {W}{tr(cfg, 'Dán toàn bộ cookie (.ROBLOSECURITY) bên dưới', 'Paste full cookie (.ROBLOSECURITY) below')}{X}")
                    box_row(f"  {Y}{tr(cfg, 'Hỗ trợ cả dạng đầy đủ hoặc chỉ phần giá trị', 'Supports full header or raw value')}{X}")
                    box_bot()
                    print()
                    raw_cookie = input(f"{ind()}{C}❯ Cookie: {X}").strip()
                    if not raw_cookie:
                        print(f"{ind()}{Y}{tr(cfg, 'Đã huỷ.', 'Cancelled.')}{X}")
                        time.sleep(0.7)
                        continue
                    cookie_val = _extract_roblosecurity(raw_cookie)
                    if not cookie_val:
                        print(f"{ind()}{R}✗ {tr(cfg, 'Không tách được .ROBLOSECURITY hợp lệ.', 'Could not extract valid .ROBLOSECURITY.')}{X}")
                        pause(cfg=cfg)
                        continue
                    anim_bar(tr(cfg, "Đang xác thực & mã hoá inject", "Verifying & encrypting inject"), steps=10, delay=0.03)
                    success, name_or_err, uid = verify_roblox_cookie(cookie_val, cfg)
                    if success:
                        applied, apply_msg = apply_cookie_to_package(target_pkg, cookie_val, cfg=cfg)
                        package_accounts[target_pkg] = {
                            "logged_in": True,
                            "username": name_or_err,
                            "user_id": uid,
                            "auth_type": "cookie",
                            "encrypted": True,
                            "credential": encrypt_cookie_secret(cookie_val),
                            "source_file": "pasted",
                            "applied_to_pkg": applied,
                        }
                        save_config(cfg)
                        acc = package_accounts[target_pkg]
                        print(f"{ind()}{G}✓ {tr(cfg, 'Đã liên kết', 'Linked')} {W}{name_or_err}{G} {tr(cfg, 'với', 'with')} {short_name}{X}")
                        print(f"{ind()}{Y}→ {apply_msg}{X}")
                    else:
                        print(f"{ind()}{R}✗ {tr(cfg, 'Thất bại:', 'Failed:')} {name_or_err}{X}")
                    pause(cfg=cfg)
                elif sub == "2":
                    clear()
                    print_banner()
                    box_title(f"{tr(cfg, 'COOKIE TỪ FILE', 'COOKIE FROM FILE')} → {short_name}")
                    box_row(f"  {W}{tr(cfg, 'Nhập đường dẫn file cookie', 'Enter cookie file path')}{X}")
                    box_row(f"  {Y}{tr(cfg, 'VD: /sdcard/Download/cookies.txt', 'Ex: /sdcard/Download/cookies.txt')}{X}")
                    box_bot()
                    print()
                    file_path = input(f"{ind()}{C}❯ {tr(cfg, 'Đường dẫn file', 'File path')}: {X}").strip().strip('"').strip("'")
                    if not file_path:
                        continue
                    extracted, cookies, extract_msg = extract_cookies_from_file(file_path, cfg)
                    if not extracted:
                        print(f"{ind()}{R}✗ {extract_msg}{X}")
                        pause(cfg=cfg)
                        continue
                    anim_bar(tr(cfg, "Đang xác thực & mã hoá inject", "Verifying & encrypting inject"), steps=10, delay=0.03)
                    matched = False
                    for c_idx, cookie_val in enumerate(cookies, 1):
                        success, name_or_err, uid = verify_roblox_cookie(cookie_val, cfg)
                        if success:
                            applied, apply_msg = apply_cookie_to_package(target_pkg, cookie_val, cfg=cfg)
                            package_accounts[target_pkg] = {
                                "logged_in": True,
                                "username": name_or_err,
                                "user_id": uid,
                                "auth_type": "cookie",
                                "encrypted": True,
                                "credential": encrypt_cookie_secret(cookie_val),
                                "source_file": file_path,
                                "applied_to_pkg": applied,
                            }
                            save_config(cfg)
                            acc = package_accounts[target_pkg]
                            print(f"{ind()}{G}✓ {tr(cfg, 'Đã liên kết', 'Linked')} {W}{name_or_err}{G} (cookie #{c_idx}) → {short_name}{X}")
                            print(f"{ind()}{Y}→ {apply_msg}{X}")
                            matched = True
                            break
                    if not matched:
                        print(f"{ind()}{R}✗ {tr(cfg, 'Không có cookie nào trong file xác thực thành công.', 'No cookie in file verified successfully.')}{X}")
                    pause(cfg=cfg)
                elif sub == "3" and acc.get("logged_in") and acc.get("credential"):
                    anim_spinner(f"Re-Inject {short_name}...", 0.8)
                    ok, msg = apply_cookie_to_package(target_pkg, str(acc.get("credential")), cfg=cfg)
                    mark = f"{G}✓{X}" if ok else f"{R}✗{X}"
                    print(f"{ind()}{mark} {msg}")
                    pause(cfg=cfg)
                elif sub == "4" and acc.get("logged_in"):
                    acc_user = str(acc.get("username") or "")
                    confirm = input(
                        f"{ind()}{R}"
                        + tr(cfg, f"Xác nhận xoá liên kết {acc_user}? [y/N]: ", f"Confirm unlinking {acc_user}? [y/N]: ")
                        + f"{X}"
                    ).strip().lower()
                    if confirm == "y":
                        package_accounts.pop(target_pkg, None)
                        save_config(cfg)
                        acc = {}
                        print(f"{ind()}{G}{tr(cfg, 'Đã xoá liên kết tài khoản.', 'Unlinked account.')}{X}")
                        time.sleep(0.9)
                    break
                else:
                    print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
                    time.sleep(0.7)
        except ValueError:
            print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
            time.sleep(0.8)


def setup_account_protect(cfg: dict[str, Any]) -> None:
    next_state = not bool(cfg.get("account_protect_enabled", False))
    cfg["account_protect_enabled"] = next_state
    save_config(cfg)
    if next_state:
        add_log("Account Protection -> ON (leave & rejoin after 1m)")
        print(f"{ind()}{G}{tr(cfg, f'Đã BẬT Bảo Vệ Account (thoát server & join lại sau {ACCOUNT_PROTECT_REJOIN_DELAY}s).', f'Account Protection ENABLED (leave & rejoin after {ACCOUNT_PROTECT_REJOIN_DELAY}s).')}{X}")
    else:
        add_log("Account Protection -> OFF")
        print(f"{ind()}{Y}{tr(cfg, 'Đã TẮT Bảo Vệ Account.', 'Account Protection DISABLED.')}{X}")
    time.sleep(1.0)


def _read_pasted_script(cfg: dict[str, Any] | None = None) -> str:
    print(f"{ind()}{W}{tr(cfg, f'Dán Script vào đây (nếu nhiều dòng, gõ {G}END{W} ở dòng mới để kết thúc):', f'Paste Script here (for multi-line, type {G}END{W} on a new line to finish):')}{X}")
    first = input(f"{ind()}{C}❯ {X}")
    if first.strip().upper() == "END":
        return ""
    lines: list[str] = [first]
    while True:
        try:
            nxt = input()
        except EOFError:
            break
        if nxt.strip().upper() == "END":
            break
        lines.append(nxt)
    return "\n".join(lines).strip()


def execute_package_script(cfg: dict[str, Any], package: str) -> tuple[bool, str]:
    scripts = cfg.get("package_scripts", {})
    entry = scripts.get(package) if isinstance(scripts, dict) else None
    if not isinstance(entry, dict) or not entry.get("enabled"):
        return False, tr(cfg, "Chưa cấu hình script cho package.", "No script configured for package.")
    script_code = str(entry.get("script") or "").strip()
    if not script_code:
        return False, tr(cfg, "Script trống.", "Script is empty.")
    try:
        AUTOEXEC_DIR.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", package)
        out_file = AUTOEXEC_DIR / f"{safe_name}_autoexec.lua"
        out_file.write_text(script_code + "\n", encoding="utf-8")
    except OSError as exc:
        return False, tr(cfg, f"Lỗi ghi file script: {exc}", f"Error writing script file: {exc}")
    if has_root():
        cmd = (
            f"PKG='{package}'; "
            f"DIR='/data/data/$PKG/files/autoexec'; "
            f"mkdir -p \"$DIR\"; "
            f"cat << 'REJOINVIP_EOF' > \"$DIR/rejoinvip_exec.lua\"\n{script_code}\nREJOINVIP_EOF\n"
            f"chown -R $(stat -c '%u:%g' /data/data/$PKG) \"$DIR\" 2>/dev/null || true"
        )
        r = run_cmd(["su", "-c", cmd], timeout=10)
        if r.returncode == 0:
            return True, tr(cfg, f"Đã đẩy & execute script vào {package} (root).", f"Injected & executed script in {package} (root).")
        return False, tr(cfg, f"Lỗi đẩy script qua root: {(r.stderr or r.stdout).strip()}", f"Root script error: {(r.stderr or r.stdout).strip()}")
    return True, tr(cfg, f"Đã chuẩn bị execute script tại {out_file.name}.", f"Prepared auto-execute script at {out_file.name}.")


def setup_auto_execute_script(cfg: dict[str, Any]) -> None:
    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "[7] TỰ ĐỘNG CHẠY SCRIPT", "[7] AUTO EXECUTE SCRIPT"))
        installed, err = list_packages()
        if err:
            packages = cfg.get("packages_to_monitor", [])
        else:
            selected = cfg.get("packages_to_monitor", [])
            packages = [p for p in selected if p in installed] if selected else match_prefix(installed, cfg.get("package_prefix", ""))
        package_scripts = cfg.setdefault("package_scripts", {})
        if not packages:
            print(f"{ind()}{R}{tr(cfg, 'Chưa có package nào. Hãy vào mục 5 cấu hình Prefix trước.', 'No packages found. Configure Prefix in option 5 first.')}{X}")
            pause(cfg=cfg)
            return
        print(f"{ind()}{W}{B}{tr(cfg, 'STT', 'NO'):<5} {'PACKAGE':<31} AUTO EXEC{X}")
        line()
        for i, pkg in enumerate(packages, 1):
            sc = package_scripts.get(pkg, {})
            if isinstance(sc, dict) and sc.get("enabled") and str(sc.get("script") or "").strip():
                st = f"{G}ON ({len(str(sc.get('script')))} chars){X}"
            else:
                st = f"{R}OFF{X}"
            short_pkg = pkg if len(pkg) <= 28 else pkg[:25] + "..."
            print(f"{ind()}{C}{i:<4}{X} {W}{short_pkg:<31}{X} {st}")
        line()
        print(f"{ind()}{C}1-N.{X} {tr(cfg, 'Chọn Package để dán / sửa Script', 'Select Package to paste / edit Script')}")
        print(f"{ind()}{C}0.{X}   {tr(cfg, 'Quay lại Menu chính', 'Back to Main Menu')}")
        line()
        choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
        if choice == "0":
            break
        try:
            idx = int(choice)
            if 1 <= idx <= len(packages):
                target_pkg = packages[idx - 1]
                existing = package_scripts.get(target_pkg) if isinstance(package_scripts.get(target_pkg), dict) else {}
                existing_len = len(str(existing.get("script") or ""))
                print(f"\n  {W}{tr(cfg, 'Package đã chọn:', 'Selected package:')} {C}{target_pkg}{X}")
                if existing.get("script"):
                    print(f"{ind()}{G}{tr(cfg, f'Hiện đang có script ({existing_len} ký tự).', f'Current script saved ({existing_len} chars).')}{X}")
                print(f"{ind()}{C}1.{X} {tr(cfg, 'Dán Script mới (bật Auto Execute khi Rejoin thành công)', 'Paste new Script (enable Auto Execute on Rejoin)')}")
                if existing.get("script"):
                    print(f"{ind()}{R}2.{X} {tr(cfg, 'Xóa Script của package này', 'Delete Script for this package')}")
                print(f"{ind()}{C}0.{X} {tr(cfg, 'Hủy', 'Cancel')}")
                sub = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
                if sub == "1":
                    print()
                    code = _read_pasted_script(cfg)
                    if not code:
                        print(f"{ind()}{R}{tr(cfg, 'Script trống, chưa lưu.', 'Empty script, not saved.')}{X}")
                        time.sleep(1.0)
                        continue
                    package_scripts[target_pkg] = {
                        "enabled": True,
                        "script": code,
                        "updated_at": datetime.now(timezone.utc).isoformat(),
                    }
                    save_config(cfg)
                    add_log(f"Auto Execute Script saved for {target_pkg} ({len(code)} chars)")
                    print(f"\n  {G}{tr(cfg, f'Đã lưu script cho {target_pkg}. Sẽ tự execute khi Rejoin thành công!', f'Saved script for {target_pkg}. Will auto-execute on Rejoin!')}{X}")
                    pause(cfg=cfg)
                elif sub == "2" and existing.get("script"):
                    package_scripts.pop(target_pkg, None)
                    save_config(cfg)
                    add_log(f"Deleted Auto Execute Script for {target_pkg}")
                    print(f"\n  {G}{tr(cfg, f'Đã xóa script của {target_pkg}.', f'Deleted script for {target_pkg}.')}{X}")
                    time.sleep(1.0)
        except ValueError:
            print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
            time.sleep(0.8)


def list_packages() -> tuple[list[str], str | None]:
    attempts = (
        ["pm", "list", "packages"],
        ["cmd", "package", "list", "packages"],
    )
    errors: list[str] = []
    for args in attempts:
        r = run_cmd(list(args), timeout=20)
        if r.returncode == 0:
            pkgs: set[str] = set()
            for raw in r.stdout.splitlines():
                item = raw.strip()
                if item.startswith("package:"):
                    item = item[8:].strip()
                if item and "." in item and " " not in item:
                    pkgs.add(item)
            return sorted(pkgs, key=str.lower), None
        errors.append((r.stderr or r.stdout or f"{args[0]} exit {r.returncode}").strip())
    return [], "; ".join(e for e in errors if e) or "Package Manager unavailable."


def match_prefix(packages: list[str], prefix: str) -> list[str]:
    p = prefix.strip().lower()
    if not p or p in {"*", "all"}:
        return packages[:]
    return [pkg for pkg in packages if p in pkg.lower()]


def get_package_pids(package: str) -> list[str]:
    pids: list[str] = []
    for cmd in (["pidof", package], ["su", "-c", f"pidof {package}"]):
        r = run_cmd(cmd, timeout=3)
        if r.returncode == 0 and r.stdout.strip():
            for p in r.stdout.strip().split():
                if p.isdigit() and p not in pids:
                    pids.append(p)
            if pids:
                return pids
    r = run_cmd(["su", "-c", "ps -A -o PID,NAME"], timeout=5)
    if r.returncode == 0 and r.stdout:
        pkg_l = package.lower()
        for line_ in r.stdout.splitlines():
            parts = line_.strip().split()
            if len(parts) >= 2 and parts[0].isdigit() and parts[-1].lower() == pkg_l:
                if parts[0] not in pids:
                    pids.append(parts[0])
    return pids


_LAST_LOGCAT_TS: dict[str, str] = {}
# Trạng thái runtime per-package (job_id, server_users,...) – reset khi rejoin
_PACKAGE_RUNTIME_STATE: dict[str, dict[str, Any]] = {}

_DISCONNECT_PATTERNS = re.compile(
    r"(same account launched|kicked|disconnected|lost connection|error code:\s*27[79]|error code:\s*26[78]|raknet.*disconnect|ondisconnect)",
    re.IGNORECASE,
)
_CONNECTED_PATTERNS = re.compile(
    r"(replicat(ion|ed)|join(ed)?\s+(place|game|server)|raknet.*connect|connected to server|playeradded)",
    re.IGNORECASE,
)
# Pattern lấy JobID từ logcat / file log của Roblox Android
_JOB_ID_LOGCAT_PATTERN = re.compile(
    r"(?:gameInstanceId|GameInstanceId|jobId|JobId|job_id|instanceId|gameId)[\"'\s:=]+([0-9a-fA-F\-]{8,64})"
    r"|Joining\s+game\s+['\"]([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['\"]",
    re.IGNORECASE,
)


def _format_logcat_ts(ts_epoch: float) -> str:
    dt = datetime.fromtimestamp(max(0.0, ts_epoch))
    return dt.strftime("%m-%d %H:%M:%S.%f")[:-3]


def extract_job_id_from_logcat(package: str, pids: list[str]) -> str | None:
    """Thử lấy Roblox JobID từ logcat hoặc file log cục bộ của Roblox."""
    if not pids or not has_root():
        return None
    since_arg = _format_logcat_ts(time.time() - 600.0)
    for p in pids:
        r = run_cmd(
            ["su", "-c", f"logcat -d -T '{since_arg}' --pid={p} 2>/dev/null | tail -n 400"],
            timeout=5,
        )
        if r.returncode == 0 and r.stdout.strip():
            for line in reversed(r.stdout.splitlines()):
                m = _JOB_ID_LOGCAT_PATTERN.search(line)
                if m:
                    jid = (m.group(1) or m.group(2) or "").strip().strip('"').strip("'")
                    if 8 <= len(jid) <= 64 and "-" in jid:
                        return jid
    # Fallback: đọc file log mới nhất trong thư mục app của Roblox
    pkg_hdr = _resolve_pkg_data_dir_shell(package)
    r_file = run_cmd(
        [
            "su",
            "-c",
            pkg_hdr
            + f'LOG_F=$(ls -t "$PKG_DIR/app_storage/logs/"*.log "$PKG_DIR/files/logs/"*.log "/sdcard/Android/data/{package}/files/logs/"*.log 2>/dev/null | head -n 1); '
            + 'if [ -n "$LOG_F" ] && [ -f "$LOG_F" ]; then tail -n 200 "$LOG_F" 2>/dev/null; fi',
        ],
        timeout=5,
    )
    if r_file.returncode == 0 and r_file.stdout.strip():
        for line in reversed(r_file.stdout.splitlines()):
            m = _JOB_ID_LOGCAT_PATTERN.search(line)
            if m:
                jid = (m.group(1) or m.group(2) or "").strip().strip('"').strip("'")
                if 8 <= len(jid) <= 64 and "-" in jid:
                    return jid
    return None


def fetch_roblox_server_player_count(place_id: str, job_id: str, cookie_val: str = "", timeout: float = 6.0) -> str | None:
    """Lấy số player hiện tại / tối đa (VD: 11/12) của server theo place_id + job_id."""
    pid = str(place_id or "").strip()
    jid = str(job_id or "").strip()
    if not pid.isdigit() or not jid or jid == "N/A":
        return None
    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 Chrome/124.0.0.0 Mobile Safari/537.36",
        "Accept": "application/json",
    }
    if cookie_val:
        headers["Cookie"] = f".ROBLOSECURITY={cookie_val}"
    cursor = ""
    for _ in range(4):
        url = f"https://games.roblox.com/v1/games/{pid}/servers/Public?sortOrder=Asc&limit=100"
        if cursor:
            url += f"&cursor={quote(cursor)}"
        try:
            req = urllib.request.Request(url, headers=headers, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            servers = data.get("data") if isinstance(data, dict) else None
            if isinstance(servers, list):
                for srv in servers:
                    if isinstance(srv, dict) and str(srv.get("id") or "").strip() == jid:
                        playing = srv.get("playing")
                        max_p = srv.get("maxPlayers")
                        if playing is not None and max_p is not None:
                            return f"{int(playing)}/{int(max_p)}"
            cursor = str((data.get("nextPageCursor") if isinstance(data, dict) else "") or "").strip()
            if not cursor:
                break
        except Exception:
            break
    # Fallback: lấy maxPlayers của place nếu server nằm quá sâu trong danh sách công khai
    try:
        m_url = f"https://games.roblox.com/v1/games/multiget-place-details?placeIds={pid}"
        m_req = urllib.request.Request(m_url, headers=headers, method="GET")
        with urllib.request.urlopen(m_req, timeout=timeout) as m_resp:
            m_data = json.loads(m_resp.read().decode("utf-8", errors="replace") or "[]")
        if isinstance(m_data, list) and m_data:
            max_p = m_data[0].get("maxPlayers")
            if max_p:
                return f"1+/{int(max_p)}"
    except Exception:
        pass
    return None


def fetch_roblox_presence_server_info(
    user_id: str,
    cookie_val: str = "",
    fallback_place_id: str = "",
    timeout: float = 6.0,
) -> tuple[str, str, str]:
    """Trả về (place_id, job_id, server_users) qua Roblox Presence + Servers API."""
    uid_str = str(user_id or "").strip()
    place_out = str(fallback_place_id or "").strip()
    job_out = ""
    users_out = ""
    if uid_str.isdigit() and cookie_val:
        try:
            payload = json.dumps({"userIds": [int(uid_str)]}).encode("utf-8")
            req = urllib.request.Request(
                "https://presence.roblox.com/v1/presence/users",
                data=payload,
                headers={
                    "User-Agent": "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 Chrome/124.0.0.0 Mobile Safari/537.36",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Cookie": f".ROBLOSECURITY={cookie_val}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                pdata = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            presences = pdata.get("userPresences") if isinstance(pdata, dict) else None
            if isinstance(presences, list) and presences:
                p0 = presences[0] if isinstance(presences[0], dict) else {}
                p_type = int(p0.get("userPresenceType") or 0)
                if p_type == 2:
                    if p0.get("placeId"):
                        place_out = str(p0.get("placeId")).strip()
                    elif p0.get("rootPlaceId"):
                        place_out = str(p0.get("rootPlaceId")).strip()
                    raw_gid = str(p0.get("gameId") or "").strip()
                    if raw_gid and raw_gid.lower() != "null" and 8 <= len(raw_gid) <= 64:
                        job_out = raw_gid
        except Exception:
            pass
    if job_out and place_out:
        cnt = fetch_roblox_server_player_count(place_out, job_out, cookie_val=cookie_val, timeout=timeout)
        if cnt:
            users_out = cnt
    return place_out, job_out, users_out


def check_disconnect_in_logcat(package: str, pids: list[str], since_epoch: float = 0.0) -> bool:
    if not pids or not has_root():
        return False
    now_epoch = time.time()
    prev_ts = _LAST_LOGCAT_TS.get(package)
    cutoff_epoch = max(since_epoch, now_epoch - 20.0)
    since_arg = prev_ts if prev_ts else _format_logcat_ts(cutoff_epoch)
    _LAST_LOGCAT_TS[package] = _format_logcat_ts(now_epoch)
    matched_lines: list[str] = []
    for p in pids:
        r = run_cmd(
            [
                "su",
                "-c",
                f"logcat -d -T '{since_arg}' --pid={p} 2>/dev/null",
            ],
            timeout=4,
        )
        if r.returncode == 0 and r.stdout.strip():
            matched_lines.extend(r.stdout.splitlines())
    if not matched_lines:
        return False
    last_state = None
    for raw_line in matched_lines:
        if _DISCONNECT_PATTERNS.search(raw_line):
            last_state = "disconnect"
        elif _CONNECTED_PATTERNS.search(raw_line):
            last_state = "connected"
    return last_state == "disconnect"


def has_active_game_connection(pids: list[str], since_rejoin_age: float = 999.0, package: str = "") -> bool:
    if not pids:
        return False
    if not has_root():
        return True
    if since_rejoin_age < 25.0:
        return True
    # Kiểm tra 1: ss UDP – chuẩn, nhưng không hoạt động trên mọi cloud phone
    pid_pattern = "|".join(f"pid={p}," for p in pids)
    r_udp = run_cmd(["su", "-c", f"ss -u -p 2>/dev/null | grep -E '{pid_pattern}'"], timeout=4)
    if r_udp.returncode == 0 and r_udp.stdout.strip():
        return True
    # Kiểm tra 2: /proc/<pid>/net/udp – hoạt động trên cloud phone / VM (Tab Nổi)
    for p in pids:
        r_net = run_cmd(
            ["su", "-c", f"cat /proc/{p}/net/udp6 /proc/{p}/net/udp 2>/dev/null | wc -l"],
            timeout=3,
        )
        try:
            # Header 1 dòng → >= 3 dòng có nghĩa là ≥2 kết nối UDP đang mở
            if int((r_net.stdout or "0").strip()) >= 3:
                return True
        except ValueError:
            pass
    # Kiểm tra 3: đếm socket fd (hạ ngưỡng từ 4 → 2 để bắt được floating window)
    for p in pids:
        chk = run_cmd(
            ["su", "-c", f"ls -l /proc/{p}/fd 2>/dev/null | grep -c 'socket:'"],
            timeout=3,
        )
        try:
            if int((chk.stdout or "0").strip()) >= 2:
                return True
        except ValueError:
            pass
    # Kiểm tra 4: package có đang hiển thị trong window manager không (bắt được Tab Nổi)
    if package:
        r_win = run_cmd(
            ["su", "-c", f"dumpsys window windows 2>/dev/null | grep '{package}' | head -3"],
            timeout=3,
        )
        if r_win.returncode == 0 and r_win.stdout.strip():
            return True
    # Kiểm tra 5: fallback – có activity nào đó đang resumed (giữ tương thích cũ)
    r_act = run_cmd(
        ["su", "-c", "dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | tail -n 1"],
        timeout=3,
    )
    if r_act.returncode == 0 and r_act.stdout.strip():
        return True
    return False


def is_running(package: str, since_rejoin_age: float = 999.0, last_check_epoch: float = 0.0) -> bool:
    pids = get_package_pids(package)
    if not pids:
        _LAST_LOGCAT_TS.pop(package, None)
        return False
    if since_rejoin_age >= 12.0 and check_disconnect_in_logcat(package, pids, since_epoch=last_check_epoch):
        return False
    if not has_active_game_connection(pids, since_rejoin_age=since_rejoin_age, package=package):
        return False
    return True


def force_stop(package: str) -> None:
    _LAST_LOGCAT_TS.pop(package, None)
    run_cmd(["am", "force-stop", package], timeout=6)
    if has_root():
        run_cmd(["su", "-c", f"am force-stop {package}"], timeout=6)
        pids = get_package_pids(package)
        for p in pids:
            if p.isdigit():
                run_cmd(["su", "-c", f"kill -9 {p} 2>/dev/null || true"], timeout=4)


def configured_packages(cfg: dict[str, Any], fallback: list[str] | None = None) -> list[str]:
    result: list[str] = []
    candidates = list(fallback or [])
    selected = cfg.get("packages_to_monitor", [])
    if isinstance(selected, list):
        candidates.extend(selected)
    accounts = cfg.get("package_accounts", {})
    if isinstance(accounts, dict):
        candidates.extend(accounts.keys())
    for item in candidates:
        pkg = str(item or "").strip()
        if pkg and pkg not in result:
            result.append(pkg)
    return result


def poll_website_command(cfg: dict[str, Any]) -> dict[str, Any]:
    global _HUB_CONNECTED
    api_key = str(cfg.get("tdat_api_key") or "").strip()
    relay_url = str(cfg.get("relay_url") or "").strip()
    if not api_key or not relay_url:
        _HUB_CONNECTED = False
        return {}
    body = json.dumps({"api_key": api_key, "event": "command_poll"}).encode("utf-8")
    req = urllib.request.Request(
        relay_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "X-API-Key": api_key,
            "User-Agent": "Mozilla/5.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
        if isinstance(data, dict) and data.get("ok") is True:
            _HUB_CONNECTED = True
            return data
        _HUB_CONNECTED = False
        if isinstance(data, dict) and _is_auth_rejection(getattr(resp, "status", 200), data):
            cfg["tdat_api_key"] = ""
            save_config(cfg)
        return {}
    except urllib.error.HTTPError as exc:
        _HUB_CONNECTED = False
        try:
            err_data = json.loads(exc.read().decode("utf-8", errors="replace") or "{}")
        except Exception:
            err_data = {}
        if isinstance(err_data, dict) and _is_auth_rejection(int(getattr(exc, "code", 0) or 0), err_data):
            cfg["tdat_api_key"] = ""
            save_config(cfg)
        return {}
    except Exception as exc:
        _HUB_CONNECTED = False
        add_log(f"Website command poll error: {exc}")
        return {}


_shutdown_poller_started = False


def start_website_shutdown_poller(cfg: dict[str, Any]) -> None:
    global _shutdown_poller_started
    if _shutdown_poller_started:
        return
    _shutdown_poller_started = True

    def worker() -> None:
        while True:
            try:
                if _HUB_CONNECTED and str(cfg.get("tdat_api_key") or "").strip() and str(cfg.get("relay_url") or "").strip():
                    result = poll_website_command(cfg)
                    if str(result.get("command") or "").strip().upper() == "SHUTDOWN":
                        cleanup_all_pending_dm_sessions()
                        add_log("Received SHUTDOWN command from Website (background poller).")
                        for pkg in configured_packages(cfg):
                            force_stop(pkg)
                        try:
                            notify_website_disconnect(cfg, "shutdown")
                        except Exception:
                            pass
                        anim_exit_tool(cfg, "Tool Được Tiến Hành Tắt Từ Xa.")
                        os._exit(0)
            except Exception as exc:
                add_log(f"Shutdown poller error: {exc}")
            time.sleep(2)

    def preview_worker() -> None:
        while True:
            try:
                api_key = str(cfg.get("tdat_api_key") or "").strip()
                relay_url = str(cfg.get("relay_url") or "").strip()
                if _HUB_CONNECTED and api_key and relay_url:
                    cap = capture_device_screenshot(max_width=640, quality=58)
                    if cap:
                        s_bytes, s_mime, _ = cap
                        if len(s_bytes) <= 1_200_000:
                            scr_b64 = f"data:{s_mime};base64," + base64.b64encode(s_bytes).decode("ascii")
                            payload = json.dumps({
                                "api_key": api_key,
                                "event": "screen_preview",
                                "screen_b64": scr_b64,
                            }).encode("utf-8")
                            req = urllib.request.Request(
                                relay_url,
                                data=payload,
                                headers={
                                    "Content-Type": "application/json",
                                    "Authorization": f"Bearer {api_key}",
                                    "X-API-Key": api_key,
                                    "User-Agent": "Mozilla/5.0",
                                },
                                method="POST",
                            )
                            with urllib.request.urlopen(req, timeout=8) as resp:
                                resp.read()
            except Exception:
                pass
            time.sleep(4)

    threading.Thread(target=worker, name="website-shutdown-poller", daemon=True).start()
    threading.Thread(target=preview_worker, name="website-preview-uploader", daemon=True).start()


def _get_screen_dimensions() -> tuple[int, int]:
    w, h = 1920, 1080
    r_disp = run_cmd(["su", "-c", "dumpsys window displays 2>/dev/null | grep -E 'cur=|app=' | head -n 3"], timeout=4)
    m_cur = re.search(r"cur=(\d+)x(\d+)", r_disp.stdout or "")
    if m_cur:
        w, h = int(m_cur.group(1)), int(m_cur.group(2))
        if w > 0 and h > 0:
            return w, h
    r_wm = run_cmd(["wm", "size"], timeout=4)
    m_wm = re.search(r"(\d+)x(\d+)", r_wm.stdout or "")
    if m_wm:
        a, b = int(m_wm.group(1)), int(m_wm.group(2))
        w, h = max(a, b), min(a, b)
    return w, h


def _get_package_task_ids(packages: list[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    if not packages or not has_root():
        return found
    pkg_set = set(packages)
    r = run_cmd(["su", "-c", r"dumpsys activity activities 2>/dev/null | grep -E 'Task\{|TaskRecord\{|taskId=|A=[0-9]+:|realActivity=|topActivity='"], timeout=6)
    current_tid = ""
    for line_ in (r.stdout or "").splitlines():
        m_tid = re.search(r"(?:Task|TaskRecord)\{[^}]*#(\d+)|taskId=(\d+)", line_)
        if m_tid:
            current_tid = m_tid.group(1) or m_tid.group(2) or ""
        for pkg in pkg_set:
            if pkg in found:
                continue
            if pkg in line_ and current_tid.isdigit():
                found[pkg] = current_tid
    if len(found) < len(packages):
        r2 = run_cmd(["su", "-c", "am stack list 2>/dev/null || cmd activity stack list 2>/dev/null"], timeout=5)
        for line_ in (r2.stdout or "").splitlines():
            for pkg in pkg_set:
                if pkg in found:
                    continue
                if pkg in line_:
                    m_tid = re.search(r"taskId=(\d+)|#(\d+)", line_)
                    if m_tid:
                        tid = m_tid.group(1) or m_tid.group(2)
                        if tid and tid.isdigit():
                            found[pkg] = tid
    return found


def arrange_floating_tabs_horizontally(packages: list[str], cfg: dict[str, Any] | None = None) -> tuple[int, str]:
    """Tự động xếp các tab nổi (freeform window) thành hàng ngang đều nhau."""
    if not has_root():
        return 0, tr(cfg, "Cần quyền Root để xếp tab nổi.", "Root required to arrange floating tabs.")
    task_map = _get_package_task_ids(packages)
    ordered = [(pkg, task_map[pkg]) for pkg in packages if pkg in task_map]
    if not ordered:
        return 0, tr(cfg, "Không tìm thấy Task ID của tab đang chạy.", "No running task IDs found.")
    screen_w, screen_h = _get_screen_dimensions()
    n = len(ordered)
    gap = 8
    top = 56
    win_h = max(320, int(screen_h * 0.78))
    bottom = min(screen_h - 24, top + win_h)
    arranged = 0
    cmds: list[str] = []
    if n == 1:
        pkg, tid = ordered[0]
        win_w = max(320, min(int(screen_w * 0.45), screen_w - gap * 2))
        right = screen_w - gap
        left = max(gap, right - win_w)
        cmds.append(
            f"(cmd activity task set-windowing-mode {tid} 5 >/dev/null 2>&1 || am task set-windowing-mode {tid} 5 >/dev/null 2>&1 || true); "
            f"(cmd activity task resize {tid} {left} {top} {right} {bottom} >/dev/null 2>&1 || am task resize {tid} {left} {top} {right} {bottom} >/dev/null 2>&1 || true)"
        )
        arranged = 1
    else:
        slot_w = max(200, (screen_w - gap * (n + 1)) // n)
        for i, (pkg, tid) in enumerate(ordered):
            left = gap + i * (slot_w + gap)
            right = min(screen_w - gap, left + slot_w)
            cmds.append(
                f"(cmd activity task set-windowing-mode {tid} 5 >/dev/null 2>&1 || am task set-windowing-mode {tid} 5 >/dev/null 2>&1 || true); "
                f"(cmd activity task resize {tid} {left} {top} {right} {bottom} >/dev/null 2>&1 || am task resize {tid} {left} {top} {right} {bottom} >/dev/null 2>&1 || true)"
            )
            arranged += 1
    run_cmd(["su", "-c", "; ".join(cmds)], timeout=10)
    return arranged, tr(cfg, f"Đã xếp {arranged} tab nổi hàng ngang ({screen_w}x{screen_h}).", f"Arranged {arranged} floating tabs horizontally ({screen_w}x{screen_h}).")


def open_game(package: str, game_id: str) -> tuple[bool, str]:
    # Xoá job_id cache khi rejoin để lấy lại job_id mới sau khi vào server
    _PACKAGE_RUNTIME_STATE.pop(package, None)
    if get_package_pids(package):
        force_stop(package)
        time.sleep(0.5)
    _LAST_LOGCAT_TS[package] = _format_logcat_ts(time.time())
    link = f"roblox://placeID={game_id}"
    r = run_cmd(
        [
            "am", "start",
            "-a", "android.intent.action.VIEW",
            "-d", link,
            "-p", package,
        ],
        timeout=12,
    )
    if r.returncode == 0:
        return True, ""
    detail = (r.stderr or r.stdout or "am start failed").strip()
    return False, detail


def parse_game_input(raw: str) -> str | None:
    text = (raw or "").strip()
    if not text:
        return None
    if "placeID=" in text or "placeId=" in text:
        for part in text.replace("?", "&").split("&"):
            if "placeid=" in part.lower():
                val = part.split("=", 1)[-1].strip()
                digits = "".join(c for c in val if c.isdigit())
                if digits:
                    return digits
    if "roblox.com" in text.lower() or "roblox://" in text.lower():
        digits = "".join(c for c in text if c.isdigit())
        if len(digits) >= 6:
            return digits
    digits = "".join(c for c in text if c.isdigit())
    if digits:
        return digits
    return None


WEBHOOK_USERNAME = "TDAT REJOIN"
WEBHOOK_THEME_IMAGE = "https://files.catbox.moe/61udxh.png"
WEBHOOK_AUTHOR_NAME = "TDAT DEV"
WEBHOOK_AVATAR_URL = "https://files.catbox.moe/xwqtow.png"


def _resolve_avatar_url(avatar_override: str | None = None) -> str:
    candidate = (avatar_override or WEBHOOK_AVATAR_URL or "").strip()
    if candidate.startswith(("http://", "https://")):
        return candidate
    return ""


def sync_webhook_profile(url: str, avatar_url: str | None = None) -> bool:
    clean_url = (url or "").strip().split("?", 1)[0]
    if not clean_url.startswith("https://"):
        return False
    av = _resolve_avatar_url(avatar_url)
    if not av:
        return False
    try:
        img_req = urllib.request.Request(
            av,
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Linux; Android 13; Mobile) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
                )
            },
            method="GET",
        )
        with urllib.request.urlopen(img_req, timeout=10) as r:
            raw_bytes = r.read(2 * 1024 * 1024)
            ctype = (r.headers.get("Content-Type") or "image/jpeg").split(";")[0].strip()
            if not ctype.startswith("image/"):
                ctype = "image/jpeg"
        b64_img = base64.b64encode(raw_bytes).decode("ascii")
        patch_payload = json.dumps({
            "name": WEBHOOK_USERNAME,
            "avatar": f"data:{ctype};base64,{b64_img}",
        }).encode("utf-8")
        patch_req = urllib.request.Request(
            clean_url,
            data=patch_payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Mozilla/5.0",
            },
            method="PATCH",
        )
        with urllib.request.urlopen(patch_req, timeout=10) as presp:
            return 200 <= presp.status < 300
    except Exception:
        return False


_SYNCED_WEBHOOK_URLS: set[str] = set()


_LAST_PREVIEW_SCREEN_TS: float = 0.0
_LAST_PREVIEW_SCREEN_SENT_TS: float = 0.0


def _downscale_png_stdlib(png_bytes: bytes, max_width: int = 640) -> bytes | None:
    try:
        if len(png_bytes) < 33 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
            return None
        pos = 8
        w = h = bit_depth = color_type = 0
        idat = bytearray()
        while pos + 8 <= len(png_bytes):
            length = struct.unpack(">I", png_bytes[pos:pos + 4])[0]
            ctype = png_bytes[pos + 4:pos + 8]
            data = png_bytes[pos + 8:pos + 8 + length]
            pos += 12 + length
            if ctype == b"IHDR" and len(data) >= 13:
                w, h, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", data[:13])
                if bit_depth != 8 or interlace != 0 or color_type not in (2, 6):
                    return None
            elif ctype == b"IDAT":
                idat.extend(data)
            elif ctype == b"IEND":
                break
        if w <= 0 or h <= 0 or not idat:
            return None
        if w <= max_width:
            return png_bytes
        bpp = 4 if color_type == 6 else 3
        stride = w * bpp
        raw = zlib.decompress(bytes(idat))
        if len(raw) < h * (stride + 1):
            return None
        rows = []
        prev = bytearray(stride)
        idx = 0
        for _ in range(h):
            ftype = raw[idx]
            idx += 1
            scan = bytearray(raw[idx:idx + stride])
            idx += stride
            if ftype == 1:
                for i in range(bpp, stride):
                    scan[i] = (scan[i] + scan[i - bpp]) & 0xFF
            elif ftype == 2:
                for i in range(stride):
                    scan[i] = (scan[i] + prev[i]) & 0xFF
            elif ftype == 3:
                for i in range(stride):
                    a = scan[i - bpp] if i >= bpp else 0
                    scan[i] = (scan[i] + ((a + prev[i]) >> 1)) & 0xFF
            elif ftype == 4:
                for i in range(stride):
                    a = scan[i - bpp] if i >= bpp else 0
                    b = prev[i]
                    c = prev[i - bpp] if i >= bpp else 0
                    p = a + b - c
                    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                    pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                    scan[i] = (scan[i] + pr) & 0xFF
            rows.append(scan)
            prev = scan
        step = max(2, (w + max_width - 1) // max_width)
        nw = max(1, w // step)
        nh = max(1, h // step)
        out_raw = bytearray()
        for ny in range(nh):
            src_row = rows[ny * step]
            out_raw.append(0)
            for nx in range(nw):
                off = (nx * step) * bpp
                out_raw.extend(src_row[off:off + 3])
        def _chunk(tag: bytes, payload: bytes) -> bytes:
            return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF)
        ihdr = struct.pack(">IIBBBBB", nw, nh, 8, 2, 0, 0, 0)
        return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(out_raw), 6)) + _chunk(b"IEND", b"")
    except Exception:
        return None


def capture_device_screenshot(max_width: int = 720, quality: int = 68) -> tuple[bytes, str, str] | None:
    """Chụp màn hình thiết bị Android (PNG/JPEG) dùng screencap."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="tdat_cap_"))
    local_png = tmp_dir / "screen.png"
    remote_png = "/data/local/tmp/tdat_screen_cap.png"
    try:
        captured = False
        if has_root():
            r = run_cmd(
                ["su", "-c", f"screencap -p {remote_png} && cp -f {remote_png} '{local_png}' && chmod 644 '{local_png}'"],
                timeout=12,
            )
            if r.returncode == 0 and local_png.exists() and local_png.stat().st_size > 100:
                captured = True
        if not captured:
            r2 = run_cmd(["screencap", "-p", str(local_png)], timeout=12)
            if r2.returncode == 0 and local_png.exists() and local_png.stat().st_size > 100:
                captured = True
        if not captured:
            return None
        raw_bytes = local_png.read_bytes()
        try:
            from PIL import Image
            import io
            im = Image.open(io.BytesIO(raw_bytes))
            if max_width > 0 and im.width > max_width:
                ratio = max_width / float(im.width)
                im = im.resize((max_width, max(1, int(im.height * ratio))), Image.LANCZOS)
            if im.mode in ("RGBA", "P"):
                im = im.convert("RGB")
            buf = io.BytesIO()
            im.save(buf, format="JPEG", quality=quality, optimize=True)
            return buf.getvalue(), "image/jpeg", "screen.jpg"
        except Exception:
            if max_width > 0 and len(raw_bytes) > 600_000:
                smaller = _downscale_png_stdlib(raw_bytes, max_width=max_width)
                if smaller and len(smaller) < len(raw_bytes):
                    return smaller, "image/png", "screen.png"
            return raw_bytes, "image/png", "screen.png"
    except Exception:
        return None
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def send_webhook(
    url: str,
    content: str,
    embeds: list[dict[str, Any]] | None = None,
    avatar_url: str | None = None,
    image_bytes: bytes | None = None,
    image_filename: str = "screen.png",
    image_mime: str = "image/png",
) -> bool:
    clean_url = (url or "").strip()
    if not clean_url or not clean_url.startswith("https://"):
        return False
    av = _resolve_avatar_url(avatar_url)
    if clean_url not in _SYNCED_WEBHOOK_URLS:
        _SYNCED_WEBHOOK_URLS.add(clean_url)
        sync_webhook_profile(clean_url, av)
    payload: dict[str, Any] = {
        "username": WEBHOOK_USERNAME,
        "avatar_url": av,
        "content": content or "",
    }
    if embeds:
        payload["embeds"] = embeds
    payload_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if image_bytes:
        boundary = f"----TDATWebhookBoundary{int(time.time() * 1000)}"
        parts: list[bytes] = [
            f"--{boundary}\r\n".encode("ascii"),
            b'Content-Disposition: form-data; name="payload_json"\r\n',
            b"Content-Type: application/json; charset=utf-8\r\n\r\n",
            payload_bytes,
            b"\r\n",
            f"--{boundary}\r\n".encode("ascii"),
            f'Content-Disposition: form-data; name="files[0]"; filename="{image_filename}"\r\n'.encode("ascii"),
            f"Content-Type: {image_mime}\r\n\r\n".encode("ascii"),
            image_bytes,
            b"\r\n",
            f"--{boundary}--\r\n".encode("ascii"),
        ]
        body_data = b"".join(parts)
        headers = {
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "User-Agent": "Mozilla/5.0",
        }
    else:
        body_data = payload_bytes
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0",
        }
    req = urllib.request.Request(
        clean_url,
        data=body_data,
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20 if image_bytes else 12) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, TimeoutError):
        return False


def build_status_embed(
    packages: list[str],
    states: dict[str, bool],
    game_id: str,
    rejoin_count: int,
    uptime_sec: float,
    package_accounts: dict[str, Any] | None = None,
    cfg: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    running = sum(1 for v in states.values() if v)
    stopped = len(packages) - running
    mins = int(uptime_sec // 60)
    secs = int(uptime_sec % 60)
    total = len(packages)
    now_dt = datetime.now()
    time_str = now_dt.strftime("%H:%M:%S")
    date_str = now_dt.strftime("%d/%m/%Y")
    acc_map = package_accounts if isinstance(package_accounts, dict) else {}
    gid_str = str(game_id or "").strip() or "—"
    gname_str = game_display_name(gid_str, cfg)
    specs = collect_system_specs()
    if stopped == 0:
        color = 0x00FFF0
    elif running == 0:
        color = 0xED4245
    else:
        color = 0xFEE75C
    account_lines: list[str] = []
    for pkg in packages[:20]:
        acc = acc_map.get(pkg) if isinstance(acc_map.get(pkg), dict) else {}
        rbx_user = str(acc.get("username") or pkg.split(".")[-1]).strip()
        status_label = "🟢 ONLINE" if states.get(pkg) else "🔴 OFFLINE"
        account_lines.append(f"👤 Username Roblox `{rbx_user}` | {status_label}")
    if not account_lines:
        account_lines.append("👤 Username Roblox `None` | ⚪ IDLE")
    banner_embed: dict[str, Any] = {
        "color": color,
        "image": {
            "url": WEBHOOK_THEME_IMAGE,
        },
    }
    info_embed: dict[str, Any] = {
        "author": {
            "name": WEBHOOK_AUTHOR_NAME,
            "icon_url": WEBHOOK_AVATAR_URL,
        },
        "title": tr(cfg, "🔄  TRẠNG THÁI REJOIN", "🔄  REJOIN STATUS"),
        "color": color,
        "fields": [
            {
                "name": tr(cfg, "📋 Thông Tin:", "📋 Accounts:"),
                "value": "\n".join(account_lines),
                "inline": False,
            },
            {
                "name": tr(cfg, "🖥️ Thông Tin Thiết Bị:", "🖥️ Device Info:"),
                "value": format_device_info_block(specs),
                "inline": False,
            },
            {
                "name": "🎮 Game ID:",
                "value": f"`{gid_str}` | **{gname_str}**",
                "inline": True,
            },
            {
                "name": tr(cfg, "⚡ Hoạt Động:", "⚡ Active:"),
                "value": f"`{running} / {total}`",
                "inline": True,
            },
            {
                "name": "⏱️ Uptime:",
                "value": f"`{mins}m {secs:02d}s`",
                "inline": True,
            },
            {
                "name": tr(cfg, "🕒 Thời Gian:", "🕒 Time:"),
                "value": f"`{time_str}` • `{date_str}`",
                "inline": False,
            },
        ],
        "footer": {
            "text": f"👑 Author: {WEBHOOK_AUTHOR_NAME}  •  {WEBHOOK_USERNAME}",
            "icon_url": WEBHOOK_AVATAR_URL,
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return [banner_embed, info_embed]


def build_test_embed(cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    time_real = datetime.now().strftime("%H:%M:%S • %d/%m/%Y")
    specs = collect_system_specs()
    banner_embed: dict[str, Any] = {
        "color": 0x00FFF0,
        "image": {
            "url": WEBHOOK_THEME_IMAGE,
        },
    }
    description = (
        f"🖥️ Thông Tin Thiết Bị\n"
        f"📱 Thiết Bị: `{specs['device']}`\n"
        f"🏷️ Hãng: `{specs['brand']}`\n\n"
        f"⚡ Bộ Xử Lý:\n"
        f"🖥️ CPU: {specs['cpu_gpu_line']}\n"
        f"🧠 Ram: `{specs['ram_plain']}`\n\n"
        f"☄️ Ước Tính Được Số Tab: `{specs['est_tabs']} Tab`\n\n"
        f"🕛 Thời Gian: `{time_real}`\n\n"
        f"👑 Thông Tin Tool\n"
        f"🧑‍💻 Tác Giả: `TDAT DEV`\n"
        f"📱 Tool Tạo: `{TOOL_CREATED_DATE}`"
    )
    info_embed: dict[str, Any] = {
        "author": {
            "name": WEBHOOK_AUTHOR_NAME,
            "icon_url": WEBHOOK_AVATAR_URL,
        },
        "title": "✪ KẾT NỐI WEBHOOK THÀNH CÔNG",
        "description": description,
        "color": 0x00FFF0,
        "footer": {
            "text": f"Author: {WEBHOOK_AUTHOR_NAME}  •  {WEBHOOK_USERNAME}",
            "icon_url": WEBHOOK_AVATAR_URL,
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    return [banner_embed, info_embed]


def clear_package_cache(package: str, cfg: dict[str, Any] | None = None) -> tuple[bool, str]:
    if has_root():
        cmd = (
            f"PKG='{package}'; "
            f"rm -rf /data/data/$PKG/cache/* /data/data/$PKG/code_cache/* "
            f"/data/data/$PKG/app_webview/Default/Cache/* "
            f"/data/data/$PKG/app_webview/Default/Code\\ Cache/* "
            f"/data/data/$PKG/app_webview/Cache/* "
            f"/sdcard/Android/data/$PKG/cache/* 2>/dev/null || true"
        )
        r = run_cmd(["su", "-c", cmd], timeout=10)
        if r.returncode == 0:
            return True, tr(cfg, "Đã xoá sạch cache (Root)", "Cleared cache completely (Root)")
        return False, tr(cfg, f"Lỗi xoá cache root: {(r.stderr or r.stdout).strip()}", f"Root clear cache error: {(r.stderr or r.stdout).strip()}")
    r = run_cmd(["pm", "trim-caches", "512M"], timeout=8)
    run_cmd(["rm", "-rf", f"/sdcard/Android/data/{package}/cache"], timeout=6)
    if r.returncode == 0:
        return True, tr(cfg, "Đã dọn cache ngoài (Non-Root)", "Cleared external cache (Non-Root)")
    return False, tr(cfg, "Cần quyền Root để xoá sâu /data/data/.../cache", "Root required to clear /data/data/.../cache")


def menu_clear_cache(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[8] XOÁ CACHE PACKAGE", "[8] CLEAR PACKAGE CACHES"))
    packages = get_monitored_packages(cfg)
    if not packages:
        box_row(f"  {R}{tr(cfg, 'Chưa có package nào được setup.', 'No monitored packages set up.')}{X}")
        box_bot()
        time.sleep(1.0)
        return
    box_row(f"  {W}{tr(cfg, 'Tổng số package sẽ dọn cache:', 'Total packages to clear cache:')} {G}{len(packages)}{X}")
    box_bot()
    anim_bar(tr(cfg, "Đang xoá cache package đã setup", "Clearing cache of setup packages"), steps=16, delay=0.025)
    for pkg in packages:
        ok, msg = clear_package_cache(pkg, cfg)
        mark = f"{G}✓{X}" if ok else f"{R}✗{X}"
        print(f"{ind()}{mark} {pkg}: {msg}")
    add_log(f"Clear cache setup packages ({len(packages)} packages)")
    pause(cfg=cfg)


def launch_package_tab_only(package: str) -> tuple[bool, str]:
    r = run_cmd(
        ["monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"],
        timeout=10,
    )
    if r.returncode == 0 and "Events injected: 1" in (r.stdout or ""):
        return True, ""
    # Fallback 1: resolve-activity rồi am start -n <component>
    resolve = run_cmd(
        ["cmd", "package", "resolve-activity", "--brief", "-c", "android.intent.category.LAUNCHER", package],
        timeout=8,
    )
    comp = ""
    for line_ in (resolve.stdout or "").splitlines():
        s = line_.strip()
        if "/" in s and not s.startswith("priority"):
            comp = s
            break
    if comp:
        r2 = run_cmd(["am", "start", "-n", comp], timeout=10)
        if r2.returncode == 0:
            return True, ""
        return False, (r2.stderr or r2.stdout or "am start failed").strip()
    # Fallback 2: am start MAIN/LAUNCHER (hoạt động khi monkey không được cài)
    r3 = run_cmd(
        [
            "am", "start",
            "-a", "android.intent.action.MAIN",
            "-c", "android.intent.category.LAUNCHER",
            "-p", package,
        ],
        timeout=10,
    )
    if r3.returncode == 0:
        return True, ""
    # Trả về lỗi rõ ràng nhất (tránh hiển thị "Command not found: monkey")
    err3 = (r3.stderr or r3.stdout or "").strip()
    err_monkey = (r.stderr or r.stdout or "").strip()
    if err3 and "monkey" not in err3.lower() and "command not found" not in err3.lower():
        return False, err3
    return False, err_monkey or "Cannot launch app"


def apply_resource_limits_to_pids(cfg: dict[str, Any], pids: list[str]) -> tuple[bool, str]:
    rl = cfg.get("resource_limit") or {}
    if not isinstance(rl, dict) or not rl.get("enabled"):
        return False, tr(cfg, "Resource limit đang tắt.", "Resource limit is disabled.")
    ram_mb = int(rl.get("ram_mb", 0) or 0)
    cpu_cores = int(rl.get("cpu_cores", 0) or 0)
    if not pids:
        return False, tr(cfg, "Chưa có PID đang chạy.", "No running PIDs found.")
    if not has_root():
        return False, tr(cfg, "Cần quyền Root để áp dụng cgroup/taskset RAM & CPU.", "Root required to apply cgroup/taskset RAM & CPU limits.")
    applied_notes: list[str] = []
    if cpu_cores > 0:
        mask = (1 << min(cpu_cores, 16)) - 1
        hex_mask = f"{mask:x}"
        for pid in pids:
            run_cmd(["su", "-c", f"taskset -p {hex_mask} {pid} >/dev/null 2>&1 || true"], timeout=4)
        applied_notes.append(f"CPU={cpu_cores} core(s) [mask 0x{hex_mask}]")
    if ram_mb > 0:
        limit_bytes = ram_mb * 1024 * 1024
        cg_script = (
            f"CG_DIR='/dev/memcg/rejoinvip_limit'; "
            f"if [ ! -d /dev/memcg ]; then CG_DIR='/sys/fs/cgroup/rejoinvip_limit'; fi; "
            f"mkdir -p \"$CG_DIR\" 2>/dev/null || true; "
            f"if [ -f \"$CG_DIR/memory.limit_in_bytes\" ]; then "
            f"echo {limit_bytes} > \"$CG_DIR/memory.limit_in_bytes\" 2>/dev/null || true; "
            f"elif [ -f \"$CG_DIR/memory.max\" ]; then "
            f"echo {limit_bytes} > \"$CG_DIR/memory.max\" 2>/dev/null || true; "
            f"fi; "
            f"for P in {' '.join(pids)}; do "
            f"echo $P > \"$CG_DIR/tasks\" 2>/dev/null || echo $P > \"$CG_DIR/cgroup.procs\" 2>/dev/null || true; "
            f"echo 500 > /proc/$P/oom_score_adj 2>/dev/null || true; "
            f"done"
        )
        run_cmd(["su", "-c", cg_script], timeout=6)
        applied_notes.append(f"RAM={ram_mb}MB")
    return True, ", ".join(applied_notes) if applied_notes else "OK"


def open_all_tabs(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[9] MỞ TẤT CẢ TAB (KHÔNG REJOIN)", "[9] OPEN ALL TABS (NO REJOIN)"))
    packages = get_monitored_packages(cfg)
    if not packages:
        box_row(f"  {R}{tr(cfg, 'Chưa có package nào được chọn.', 'No monitored packages found.')}{X}")
        box_bot()
        pause(cfg=cfg)
        return
    delay_sec = int(cfg.get("tab_open_delay", 3))
    pkg_accounts = cfg.get("package_accounts", {})
    box_row(f"  {W}{tr(cfg, 'Tổng số Tab', 'Total Tabs')}  : {G}{len(packages)}{X}")
    box_row(f"  {W}{tr(cfg, 'Delay mở tab', 'Tab Delay')}   : {G}{delay_sec}s{X}")
    box_row(f"  {W}{tr(cfg, 'Quy trình', 'Flow')}         : {C}{tr(cfg, 'Mở Package → Login Cookie → Tắt', 'Open Package → Login Cookie → Close')}{X}")
    box_bot()
    print()
    done_count = 0
    for i, pkg in enumerate(packages, 1):
        short = pkg.split(".")[-1]
        acc = pkg_accounts.get(pkg, {}) if isinstance(pkg_accounts, dict) else {}
        print(f"{ind()}{C}[{i}/{len(packages)}]{X} {W}{tr(cfg, 'Mở package', 'Opening package')} {G}{pkg}{X}...")
        ok, detail = launch_package_tab_only(pkg)
        if not ok:
            print(f"{ind()}  {R}✗ {tr(cfg, 'Lỗi mở', 'Failed to open')} {short}: {clip(detail, 45)}{X}")
            force_stop(pkg)
            if i < len(packages) and delay_sec > 0:
                time.sleep(delay_sec)
            continue
        time.sleep(1.0)
        if acc.get("logged_in") and acc.get("credential"):
            ck_ok, ck_msg = apply_cookie_to_package(pkg, str(acc.get("credential")), init_if_needed=False, cfg=cfg)
            print(f"{ind()}  {G if ck_ok else Y}• Login Cookie Acc ({short}): {clip(ck_msg, 48)}{X}")
        else:
            print(f"{ind()}  {Y}• {short}: {tr(cfg, 'chưa có cookie acc lưu sẵn', 'no saved cookie account')}{X}")
        pids = get_package_pids(pkg)
        if pids and cfg.get("resource_limit", {}).get("enabled"):
            lim_ok, lim_msg = apply_resource_limits_to_pids(cfg, pids)
            if lim_ok:
                print(f"{ind()}  {C}⚙ Limit: {lim_msg}{X}")
        force_stop(pkg)
        done_count += 1
        print(f"{ind()}  {G}✓ {tr(cfg, 'Xong & đã tắt', 'Done & closed')} {short}{X}")
        if i < len(packages) and delay_sec > 0:
            time.sleep(delay_sec)
    add_log(f"Open All Tabs (Open -> Login Cookie -> Close): {done_count}/{len(packages)} done (delay={delay_sec}s)")
    print(f"\n  {G}{tr(cfg, f'Hoàn tất {done_count}/{len(packages)} package.', f'Finished {done_count}/{len(packages)} packages.')}{X}")
    pause(cfg=cfg)


def setup_tab_delay(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[10] CẤU HÌNH DELAY MỞ TAB", "[10] CONFIG TAB OPEN DELAY"))
    curr = int(cfg.get("tab_open_delay", 3))
    box_row(f"  {W}{tr(cfg, 'Delay mở tab hiện tại', 'Current Tab Open Delay')} : {G}{curr}s{X}")
    box_row(f"  {W}{tr(cfg, 'Phạm vi cho phép', 'Allowed Range')}         : {Y}0 - 120 {tr(cfg, 'giây', 'seconds')}{X}")
    box_bot()
    print()
    val = input(f"{ind()}{C}❯ {tr(cfg, 'Nhập số giây delay giữa mỗi lần mở tab (Enter giữ nguyên)', 'Enter delay seconds between tabs (Enter to keep)')}: {X}").strip()
    if not val:
        print(f"{ind()}{Y}{tr(cfg, 'Giữ nguyên cấu hình cũ.', 'Kept current delay.')}{X}")
        time.sleep(0.8)
        return
    try:
        sec = int(val)
        if not (0 <= sec <= 120):
            raise ValueError
        cfg["tab_open_delay"] = sec
        save_config(cfg)
        add_log(f"Config Tab Open Delay -> {sec}s")
        print(f"{ind()}{G}{tr(cfg, f'Đã lưu Delay mở tab: {sec}s', f'Saved Tab Open Delay: {sec}s')}{X}")
        time.sleep(1.0)
    except ValueError:
        print(f"{ind()}{R}{tr(cfg, 'Giá trị không hợp lệ (nhập số nguyên 0..120).', 'Invalid number (0..120).')}{X}")
        time.sleep(1.0)


def logout_and_wipe_package(cfg: dict[str, Any], package: str) -> tuple[bool, str]:
    force_stop(package)
    time.sleep(0.3)
    pkg_accounts = cfg.get("package_accounts")
    if isinstance(pkg_accounts, dict):
        pkg_accounts.pop(package, None)
    save_config(cfg)
    vault_file = DATA_DIR / "accounts" / f"{package}.enc"
    try:
        vault_file.unlink(missing_ok=True)
    except OSError:
        pass
    if has_root():
        cmd = (
            f"PKG='{package}'; "
            f"rm -rf /data/data/$PKG/app_webview/Default/Cookies* "
            f"/data/data/$PKG/app_webview/Cookies* "
            f"/data/data/$PKG/app_webview/Default/Local\\ Storage/* "
            f"/data/data/$PKG/app_webview/Default/Session\\ Storage/* "
            f"/data/data/$PKG/shared_prefs/rejoinvip_cookie.xml "
            f"/data/data/$PKG/shared_prefs/*roblox* 2>/dev/null || true"
        )
        r = run_cmd(["su", "-c", cmd], timeout=10)
        if r.returncode == 0:
            return True, tr(cfg, "Đã Logout & xoá sạch Cookie (WebView + Vault).", "Logged out & wiped all cookies (WebView + Vault).")
        return False, tr(cfg, f"Lỗi root: {(r.stderr or r.stdout).strip()}", f"Root error: {(r.stderr or r.stdout).strip()}")
    return True, tr(cfg, "Đã xoá Cookie khỏi Vault/Config (máy chưa Root).", "Removed Cookie from Vault/Config (Non-Root).")


def menu_logout_packages(cfg: dict[str, Any]) -> None:
    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "[11] LOGOUT & XOÁ COOKIE PACKAGE", "[11] LOGOUT & WIPE PACKAGE COOKIE"))
        packages = get_monitored_packages(cfg)
        pkg_accounts = cfg.get("package_accounts", {})
        if not packages:
            box_row(f"  {R}{tr(cfg, 'Chưa có package nào được chọn.', 'No monitored packages found.')}{X}")
            box_bot()
            pause(cfg=cfg)
            return
        for i, pkg in enumerate(packages, 1):
            acc = pkg_accounts.get(pkg, {}) if isinstance(pkg_accounts, dict) else {}
            if acc.get("logged_in"):
                st = f"{G}{acc.get('username')}{X}"
            else:
                st = f"{Y}{tr(cfg, 'Trống / Đã Logout', 'Empty / Logged out')}{X}"
            short = pkg if len(pkg) <= 28 else pkg[:25] + "..."
            box_row(f"  {C}{i:<3}{X} {W}{short:<30}{X} {st}")
        box_mid()
        box_row(f"  {R}A.{X}   {tr(cfg, 'LOGOUT ALL (Đăng xuất & xoá cookie tất cả)', 'LOGOUT ALL (Logout & wipe all cookies)')}")
        box_row(f"  {C}1-N.{X} {tr(cfg, 'Chọn Package để Logout & xoá cookie', 'Select Package to Logout & wipe cookie')}")
        box_row(f"  {C}0.{X}   {tr(cfg, 'Quay lại Menu chính', 'Back to Main Menu')}")
        box_bot()
        print()
        choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
        if choice == "0":
            return
        if choice.lower() == "a":
            confirm = input(f"{ind()}{R}{tr(cfg, 'Xác nhận LOGOUT ALL & xoá toàn bộ cookie? [y/N]: ', 'Confirm LOGOUT ALL & wipe all cookies? [y/N]: ')}{X}").strip().lower()
            if confirm != "y":
                continue
            anim_bar(tr(cfg, "Đang Logout & xoá cookie tất cả", "Logging out & wiping all"), steps=16, delay=0.025)
            for pkg in packages:
                ok, msg = logout_and_wipe_package(cfg, pkg)
                mark = f"{G}✓{X}" if ok else f"{R}✗{X}"
                print(f"{ind()}{mark} {pkg}: {msg}")
            add_log(f"LOGOUT ALL executed for {len(packages)} packages")
            pause(tr(cfg, "Nhấn Enter để tiếp tục...", "Press Enter to continue..."), cfg)
            continue
        try:
            idx = int(choice)
            if 1 <= idx <= len(packages):
                target = packages[idx - 1]
                anim_spinner(tr(cfg, f"Đang Logout {target}...", f"Logging out {target}..."), 0.7)
                ok, msg = logout_and_wipe_package(cfg, target)
                mark = f"{G}✓{X}" if ok else f"{R}✗{X}"
                print(f"\n  {mark} {target}: {msg}")
                add_log(f"LOGOUT package {target}: {msg}")
                pause(tr(cfg, "Nhấn Enter để tiếp tục...", "Press Enter to continue..."), cfg)
        except ValueError:
            print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
            time.sleep(0.8)


def setup_resource_limit(cfg: dict[str, Any]) -> None:
    while True:
        clear()
        print_banner()
        box_title(tr(cfg, "[12] GIỚI HẠN RAM - CPU", "[12] LIMIT RAM - CPU"))
        rl = cfg.get("resource_limit") or {"enabled": False, "ram_mb": 0, "cpu_cores": 0}
        st = f"{G}ON{X}" if rl.get("enabled") else f"{R}OFF{X}"
        ram_val = int(rl.get("ram_mb", 0) or 0)
        cpu_val = int(rl.get("cpu_cores", 0) or 0)
        ram_txt = f"{ram_val} MB" if ram_val > 0 else tr(cfg, "Không giới hạn", "Unlimited")
        cpu_txt = f"{cpu_val} Core(s)" if cpu_val > 0 else tr(cfg, "Không giới hạn", "Unlimited")
        box_row(f"  {W}{tr(cfg, 'Trạng thái', 'Status')}    : {st}")
        box_row(f"  {W}{tr(cfg, 'Giới hạn RAM', 'RAM Limit')} : {G}{ram_txt}{X}")
        box_row(f"  {W}{tr(cfg, 'Giới hạn CPU', 'CPU Limit')} : {G}{cpu_txt}{X}")
        box_mid()
        box_row(f"  {C}1.{X} {tr(cfg, 'Thiết lập Giới hạn RAM (MB)', 'Set RAM Limit (MB)')}")
        box_row(f"  {C}2.{X} {tr(cfg, 'Thiết lập Giới hạn CPU (Số nhân / Cores)', 'Set CPU Limit (Cores)')}")
        box_row(f"  {G}3.{X} {tr(cfg, 'Bật & Áp dụng ngay cho các tab đang chạy', 'Enable & Apply now to running tabs')}")
        box_row(f"  {R}4.{X} {tr(cfg, 'Tắt giới hạn RAM - CPU', 'Disable RAM - CPU Limit')}")
        box_row(f"  {C}0.{X} {tr(cfg, 'Quay lại Menu chính', 'Back to Main Menu')}")
        box_bot()
        print()
        choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()
        if choice == "0":
            return
        if choice == "1":
            raw = input(f"{ind()}{C}❯ {tr(cfg, 'Nhập RAM tối đa mỗi tab (MB, nhập 0 = không giới hạn, VD: 1024): ', 'Enter max RAM per tab (MB, 0 = unlimited, e.g. 1024): ')}{X}").strip()
            try:
                mb = int(raw)
                if mb < 0 or mb > 65536:
                    raise ValueError
                rl["ram_mb"] = mb
                rl["enabled"] = (mb > 0 or int(rl.get("cpu_cores", 0)) > 0)
                cfg["resource_limit"] = rl
                save_config(cfg)
                print(f"{ind()}{G}RAM Limit = {mb} MB{X}")
                time.sleep(0.9)
            except ValueError:
                print(f"{ind()}{R}{tr(cfg, 'Số MB không hợp lệ.', 'Invalid MB value.')}{X}")
                time.sleep(0.9)
        elif choice == "2":
            raw = input(f"{ind()}{C}❯ {tr(cfg, 'Nhập số nhân CPU tối đa (1-16, nhập 0 = không giới hạn): ', 'Enter max CPU cores (1-16, 0 = unlimited): ')}{X}").strip()
            try:
                cores = int(raw)
                if cores < 0 or cores > 32:
                    raise ValueError
                rl["cpu_cores"] = cores
                rl["enabled"] = (int(rl.get("ram_mb", 0)) > 0 or cores > 0)
                cfg["resource_limit"] = rl
                save_config(cfg)
                print(f"{ind()}{G}CPU Limit = {cores} Core(s){X}")
                time.sleep(0.9)
            except ValueError:
                print(f"{ind()}{R}{tr(cfg, 'Số nhân CPU không hợp lệ.', 'Invalid CPU core count.')}{X}")
                time.sleep(0.9)
        elif choice == "3":
            if int(rl.get("ram_mb", 0)) <= 0 and int(rl.get("cpu_cores", 0)) <= 0:
                print(f"{ind()}{Y}{tr(cfg, 'Vui lòng đặt RAM hoặc CPU > 0 trước khi bật.', 'Please set RAM or CPU > 0 first.')}{X}")
                time.sleep(1.1)
                continue
            rl["enabled"] = True
            cfg["resource_limit"] = rl
            save_config(cfg)
            packages = get_monitored_packages(cfg)
            all_pids: list[str] = []
            for p in packages:
                all_pids.extend(get_package_pids(p))
            ok, msg = apply_resource_limits_to_pids(cfg, all_pids)
            add_log(f"Resource Limit ON: {rl} | apply={msg}")
            print(f"{ind()}{G}{msg}{X}")
            pause(tr(cfg, "Nhấn Enter để tiếp tục...", "Press Enter to continue..."), cfg)
        elif choice == "4":
            rl["enabled"] = False
            cfg["resource_limit"] = rl
            save_config(cfg)
            add_log("Resource Limit OFF")
            print(f"{ind()}{Y}{tr(cfg, 'Đã tắt giới hạn RAM - CPU.', 'Disabled RAM - CPU limit.')}{X}")
            time.sleep(0.9)


def setup_language(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[13] NGÔN NGỮ / LANGUAGE", "[13] LANGUAGE / NGÔN NGỮ"))
    curr = "Tiếng Việt (VI)" if cfg.get("language", "vi") == "vi" else "English (EN)"
    box_row(f"  {W}{tr(cfg, 'Ngôn ngữ hiện tại', 'Current Language')} : {G}{curr}{X}")
    box_mid()
    box_row(f"  {C}1.{X} Tiếng Việt (Vietnamese)")
    box_row(f"  {C}2.{X} English (Tiếng Anh)")
    box_row(f"  {C}0.{X} {tr(cfg, 'Quay lại', 'Back')}")
    box_bot()
    print()
    choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn ngôn ngữ', 'Select language')}: {X}").strip()
    if choice == "1":
        cfg["language"] = "vi"
        save_config(cfg)
        add_log("Language set to Vietnamese (vi)")
        print(f"{ind()}{G}Đã chuyển sang Tiếng Việt.{X}")
        time.sleep(0.9)
    elif choice == "2":
        cfg["language"] = "en"
        save_config(cfg)
        add_log("Language set to English (en)")
        print(f"{ind()}{G}Switched language to English.{X}")
        time.sleep(0.9)


def save_all_config_menu(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[14] LƯU CẤU HÌNH", "[14] SAVE CONFIG"))
    anim_bar(tr(cfg, "Đang lưu cấu hình", "Saving config"), steps=16, delay=0.025)

    ok_main = save_config(cfg)
    ok_bak = write_multilayer_backup_config(cfg)

    n_pkg = len(cfg.get("packages_to_monitor", []))
    n_acc = sum(1 for v in (cfg.get("package_accounts") or {}).values() if isinstance(v, dict) and v.get("logged_in"))
    n_scr = sum(1 for v in (cfg.get("package_scripts") or {}).values() if isinstance(v, dict) and v.get("enabled"))
    rl = cfg.get("resource_limit") or {}

    if ok_main:
        box_row(f"  {G}✓ {tr(cfg, 'Đã lưu cấu hình:', 'Saved config:')}{X} {W}{CONFIG_PATH.name}{X}")
    else:
        box_row(f"  {R}✗ {tr(cfg, 'Lỗi ghi file cấu hình!', 'Failed writing config file!')}{X}")
    if ok_bak:
        box_row(f"  {G}✓ {tr(cfg, 'Xuất file TXT:', 'Exported TXT:')}{X} {W}{EXPORT_TXT_PATH.name}{X}")
        box_row(f"  {C}  → {clip(str(EXPORT_TXT_PATH), 50)}{X}")
        dl_txt = Path("/sdcard/Download/rejoinvip_config.txt")
        if dl_txt.exists():
            box_row(f"  {C}  → {clip(str(dl_txt), 50)}{X}")
    else:
        box_row(f"  {Y}! {tr(cfg, 'Không ghi được file backup.', 'Failed writing backup file.')}{X}")
    box_mid()
    box_row(f"  {W}Game ID    : {G}{cfg.get('game_id')}{X}")
    box_row(f"  {W}Prefix     : {G}{cfg.get('package_prefix')}{X} ({G}{n_pkg}{X} packages)")
    box_row(f"  {W}Cookies    : {G}{n_acc}{X} (ENC1)  |  {W}Scripts : {G}{n_scr}{X}")
    box_row(f"  {W}Tab Delay  : {G}{cfg.get('tab_open_delay', 3)}s{X}  |  {W}Protect : {G if cfg.get('account_protect_enabled') else R}{'ON' if cfg.get('account_protect_enabled') else 'OFF'}{X}")
    box_row(f"  {W}Limit      : {G if rl.get('enabled') else R}{'ON' if rl.get('enabled') else 'OFF'}{X} (RAM={rl.get('ram_mb', 0)}MB, CPU={rl.get('cpu_cores', 0)})")
    box_row(f"  {W}Language   : {C}{str(cfg.get('language', 'vi')).upper()}{X}")
    box_bot()
    add_log(f"Save Config: ok={ok_main}, bak={ok_bak}, pkgs={n_pkg}, accs={n_acc}, scripts={n_scr}")
    pause(tr(cfg, "Nhấn Enter để quay lại Menu chính...", "Press Enter to return to Main Menu..."), cfg)


def paste_and_apply_config_menu(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[15] DÁN CẤU HÌNH / PASTE CONFIG", "[15] PASTE CONFIG"))
    box_row(f"  {W}{tr(cfg, 'Dán chuỗi cấu hình hoặc nhập đường dẫn file cấu hình', 'Paste config string or enter config file path')}{X}")
    box_row(f"  {G}{tr(cfg, 'Hỗ trợ Base64 nhiều lớp (không cần chìa khóa) & JSON', 'Supports multi-layer Base64 (no key needed) & JSON')}{X}")
    box_row(f"  {Y}{tr(cfg, 'Bấm Enter để áp dụng ngay (Enter trống = huỷ)', 'Press Enter to apply immediately (empty = cancel)')}{X}")
    box_bot()
    print()
    raw_in = input(f"{ind()}{C}❯ {tr(cfg, 'Dán Config / File Config', 'Paste Config / Config File')}: {X}").strip()
    if not raw_in:
        print(f"{ind()}{Y}{tr(cfg, 'Đã huỷ.', 'Cancelled.')}{X}")
        time.sleep(0.8)
        return
    anim_bar(tr(cfg, "Đang giải mã & áp dụng cấu hình", "Decoding & applying config"), steps=14, delay=0.025)
    ok, parsed_cfg, msg = parse_config_input_or_file(raw_in, cfg)
    if not ok or not isinstance(parsed_cfg, dict):
        print(f"{ind()}{R}✗ {msg}{X}")
        pause(cfg=cfg)
        return
    cfg.clear()
    cfg.update(parsed_cfg)
    saved = save_config(cfg)
    write_multilayer_backup_config(cfg)
    n_pkg = len(cfg.get("packages_to_monitor", []))
    n_acc = sum(1 for v in (cfg.get("package_accounts") or {}).values() if isinstance(v, dict) and v.get("logged_in"))
    n_scr = sum(1 for v in (cfg.get("package_scripts") or {}).values() if isinstance(v, dict) and v.get("enabled"))
    print(f"{ind()}{G}✓ {msg} ({tr(cfg, 'Không cần chìa khóa', 'No key required')}) — saved={saved}{X}")
    print(f"{ind()}{W}Game ID: {G}{cfg.get('game_id')}{X} | {W}Packages: {G}{n_pkg}{X} | {W}Cookies: {G}{n_acc}{X} | {W}Scripts: {G}{n_scr}{X}")
    add_log(f"Paste/Apply Config OK: game_id={cfg.get('game_id')}, pkgs={n_pkg}, accs={n_acc}, scripts={n_scr}")
    pause(tr(cfg, "Nhấn Enter để quay lại Menu chính...", "Press Enter to return to Main Menu..."), cfg)


def print_console_status(
    packages: list[str],
    states: dict[str, bool],
    game_id: str,
    cycle: int,
    rejoin_count: int,
    uptime_sec: float,
    protect_on: bool = False,
    cfg: dict[str, Any] | None = None,
) -> None:
    clear()
    print_banner()
    online = sum(1 for v in states.values() if v)
    offline = len(packages) - online
    mins = int(uptime_sec // 60)
    secs = int(uptime_sec % 60)
    ts = datetime.now().strftime("%H:%M:%S")
    pulse = ["●", "◉", "◎", "○", "◎", "◉"][cycle % 6]
    total = max(1, len(packages))
    filled = int(28 * online / total)
    live_bar = f"{G}{'█' * filled}{X}{W}{'░' * (28 - filled)}{X}"
    ap_txt = f"{G}ON{X}" if protect_on else f"{R}OFF{X}"
    box_title(tr(cfg, "TRẠNG THÁI GIÁM SÁT", "MONITORING STATUS"))
    box_row(f"  {W}{tr(cfg, 'Giờ', 'Time')}{X}      {G}{ts}{X}      {W}{tr(cfg, 'Vòng', 'Cycle')}{X}   {G}{cycle}{X}  {C}{pulse}{X}")
    box_row(f"  {W}Game{X}     {G}{clip(game_display_name(str(game_id), cfg), 18)}{X}  {W}{tr(cfg, 'Bảo vệ', 'Protect')}{X} {ap_txt}")
    box_row(
        f"  {W}Online{X}   {G}{online}{X}   "
        f"{W}Offline{X} {R}{offline}{X}   "
        f"{W}Rejoin{X} {Y}{rejoin_count}{X}"
    )
    box_row(f"  {W}Uptime{X}   {G}{mins}m {secs:02d}s{X}")
    box_row(f"  {W}Live{X}     {live_bar}")
    box_mid()
    box_row(f"  {C}{'#':<4} {'PACKAGE':<34} {tr(cfg, 'TRẠNG THÁI', 'STATUS'):<10}{X}")
    box_mid()
    for i, pkg in enumerate(packages, 1):
        short = pkg if len(pkg) <= 32 else pkg[:29] + "..."
        if states.get(pkg):
            status = f"{G}ONLINE{X}"
            mark = f"{G}●{X}"
        else:
            status = f"{R}OFFLINE{X}"
            mark = f"{R}●{X}"
        box_row(f"  {mark} {i:<3} {short:<34} {status}")
    box_bot()
    print(f"\n  {Y}{tr(cfg, 'Ctrl+C để dừng giám sát', 'Press Ctrl+C to stop monitoring')}{X}\n")
    sys.stdout.flush()


def start_auto_rejoin(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[1] BẮT ĐẦU AUTO REJOIN", "[1] START AUTO REJOIN"))
    ok, detail = verify_still_member(cfg, force=True)
    if not ok:
        handle_discord_leave(cfg, detail)
        return
    check_and_assign_accounts(cfg)
    if not cfg["game_id"]:
        box_row(f"  {R}{tr(cfg, 'Chưa setup Game ID. Vào menu 2 trước.', 'Game ID not configured. Go to option 2 first.')}{X}")
        box_bot()
        pause(cfg=cfg)
        return
    installed, err = list_packages()
    if err:
        box_row(f"  {R}{clip(err, 52)}{X}")
        box_bot()
        pause(cfg=cfg)
        return
    selected = cfg.get("packages_to_monitor", [])
    if selected:
        packages = [p for p in selected if p in installed]
        missing = [p for p in selected if p not in installed]
        if missing:
            add_log(f"Skipped {len(missing)} uninstalled packages.")
    else:
        packages = match_prefix(installed, cfg["package_prefix"])
    if not packages:
        box_row(f"  {R}{tr(cfg, 'Không tìm thấy package khớp prefix.', 'No packages match prefix.')}{X}")
        box_row(f"  {Y}{tr(cfg, 'Vào menu 5 để config Package Prefix.', 'Go to option 5 to configure Package Prefix.')}{X}")
        box_bot()
        pause(cfg=cfg)
        return
    pkg_accounts = cfg.get("package_accounts", {})
    for pkg in packages:
        acc = pkg_accounts.get(pkg, {})
        if acc.get("logged_in") and acc.get("credential"):
            apply_cookie_to_package(pkg, str(acc.get("credential")), init_if_needed=True, cfg=cfg)
    protect_on = bool(cfg.get("account_protect_enabled", False))
    box_row(f"  {W}Game        : {G}{game_display_name(str(cfg.get('game_id') or ''), cfg)}{X}")
    box_row(f"  {W}Packages    : {G}{len(packages)}{X}")
    box_row(f"  {W}Check delay : {G}{cfg['check_delay']}s{X}")
    box_row(f"  {W}Cooldown    : {G}{cfg['cooldown_seconds']}s{X}")
    ap_label = tr(cfg, "BẬT (1P rejoin)", "ON (1m rejoin)") if protect_on else tr(cfg, "TẮT", "OFF")
    box_row(f"  {W}{tr(cfg, 'Bảo vệ Acc', 'Account Prot')}: {G + ap_label + X if protect_on else R + ap_label + X}")
    wh = f"{G}{tr(cfg, 'BẬT', 'ON')}{X}" if cfg["webhook_enabled"] and cfg["webhook_url"] else f"{R}{tr(cfg, 'TẮT', 'OFF')}{X}"
    box_row(f"  {W}Webhook     : {wh}")
    box_mid()
    for i, pkg in enumerate(packages, 1):
        box_row(f"  {C}{i}.{X} {pkg}")
    box_bot()
    anim_bar(tr(cfg, "Đang khởi động giám sát", "Starting monitor"), steps=18, delay=0.03)
    add_log(f"Start Auto Rejoin — {len(packages)} package | GameID={cfg['game_id']} | Protect={protect_on}")
    last_rejoin: dict[str, float] = {}
    grace_until: dict[str, float] = {}
    pending_rejoin_at: dict[str, float] = {}
    pending_exec_after: dict[str, float] = {}
    last_check_epoch_map: dict[str, float] = {}
    rejoin_count = 0
    start_time = time.monotonic()
    last_webhook = time.monotonic()
    last_protect_cycle = time.monotonic()
    last_discord_check = time.time()
    cycle = 0
    action_log: list[str] = []
    pending_arrange_at: float = (time.monotonic() + 3.5) if cfg.get("auto_arrange_tabs", True) else 0.0
    GRACE_SECONDS = 35
    try:
        while True:
            cycle += 1
            now = time.monotonic()
            now_epoch = time.time()
            protect_on = bool(cfg.get("account_protect_enabled", False))
            if time.time() - last_discord_check >= DISCORD_RECHECK_SECONDS:
                ok, detail = verify_still_member(cfg, force=True)
                last_discord_check = time.time()
                if not ok:
                    handle_discord_leave(cfg, detail, packages)
                    return
            if protect_on and (now - last_protect_cycle) >= ACCOUNT_PROTECT_CYCLE_INTERVAL:
                last_protect_cycle = now
                for pkg in packages:
                    short = pkg.split(".")[-1]
                    force_stop(pkg)
                    grace_until[pkg] = 0.0
                    pending_rejoin_at[pkg] = now + ACCOUNT_PROTECT_REJOIN_DELAY
                    action_log.append(f"{Y}🛡 {tr(cfg, f'Thoát {short} → join lại sau 1P', f'Closed {short} → rejoin in 1m')}{X}")
                    add_log(f"Account Protect: closed {pkg}, scheduled rejoin in {ACCOUNT_PROTECT_REJOIN_DELAY}s.")
            for pkg in packages:
                target_t = pending_rejoin_at.get(pkg)
                if target_t is not None and now >= target_t:
                    pending_rejoin_at.pop(pkg, None)
                    short = pkg.split(".")[-1]
                    acc = pkg_accounts.get(pkg, {})
                    if acc.get("logged_in") and acc.get("credential"):
                        apply_cookie_to_package(pkg, str(acc.get("credential")), init_if_needed=False, cfg=cfg)
                    ok, detail = open_game(pkg, cfg["game_id"])
                    stamp = time.monotonic()
                    last_rejoin[pkg] = stamp
                    grace_until[pkg] = stamp + GRACE_SECONDS
                    rejoin_count += 1
                    if ok:
                        pending_exec_after[pkg] = stamp + 4.0
                        action_log.append(f"{G}🛡 REJOIN 1M {short}{X}")
                        add_log(f"Account Protect: rejoined {short} after 1m.")
                    else:
                        action_log.append(f"{R}✗ {short}: {clip(detail, 40)}{X}")
                        add_log(f"Account Protect error opening {short}: {clip(detail, 100)}")
            states: dict[str, bool] = {}
            for pkg in packages:
                rejoin_age = now - last_rejoin.get(pkg, -10_000.0)
                prev_epoch = last_check_epoch_map.get(pkg, now_epoch - max(10.0, float(cfg["check_delay"]) + 5.0))
                if now < grace_until.get(pkg, 0.0):
                    running = bool(get_package_pids(pkg))
                else:
                    running = is_running(pkg, since_rejoin_age=rejoin_age, last_check_epoch=prev_epoch)
                last_check_epoch_map[pkg] = now_epoch
                states[pkg] = running
            offline = [
                pkg for pkg, run in states.items()
                if not run and pkg not in pending_rejoin_at
            ]
            print_console_status(
                packages, states, cfg["game_id"], cycle, rejoin_count, now - start_time, protect_on, cfg
            )
            for line_ in action_log[-4:]:
                print(f"{ind()}{line_}")
            action_log.clear()
            for pkg in offline:
                short = pkg.split(".")[-1]
                last = last_rejoin.get(pkg, 0.0)
                if now - last < cfg["cooldown_seconds"]:
                    continue
                force_stop(pkg)
                time.sleep(0.5)
                acc = pkg_accounts.get(pkg, {})
                if acc.get("logged_in") and acc.get("credential"):
                    apply_cookie_to_package(pkg, str(acc.get("credential")), init_if_needed=False, cfg=cfg)
                ok, detail = open_game(pkg, cfg["game_id"])
                stamp = time.monotonic()
                last_rejoin[pkg] = stamp
                grace_until[pkg] = stamp + GRACE_SECONDS
                rejoin_count += 1
                add_log(f"{pkg} OFFLINE / DISCONNECTED → force-stop & rejoin.")
                if ok:
                    pending_exec_after[pkg] = stamp + 4.0
                    if cfg.get("auto_arrange_tabs", True):
                        pending_arrange_at = stamp + 4.5
                    action_log.append(f"{G}⟳ REJOIN {short}{X}")
                    add_log(f"Reopened {short}.")
                else:
                    action_log.append(f"{R}✗ {short}: {clip(detail, 40)}{X}")
                    add_log(f"Error reopening {short}: {clip(detail, 100)}")
            if cfg.get("resource_limit", {}).get("enabled"):
                active_pids: list[str] = []
                for pkg, is_on in states.items():
                    if is_on:
                        active_pids.extend(get_package_pids(pkg))
                if active_pids:
                    apply_resource_limits_to_pids(cfg, active_pids)
            if pending_arrange_at > 0 and now >= pending_arrange_at:
                pending_arrange_at = 0.0
                arr_n, arr_msg = arrange_floating_tabs_horizontally(packages, cfg)
                if arr_n > 0:
                    action_log.append(f"{C}⊞ {arr_msg}{X}")
                    add_log(f"Auto Arrange Tabs: {arr_msg}")
            for pkg in list(pending_exec_after.keys()):
                if now >= pending_exec_after[pkg] and states.get(pkg):
                    pending_exec_after.pop(pkg, None)
                    short = pkg.split(".")[-1]
                    exec_ok, exec_msg = execute_package_script(cfg, pkg)
                    if exec_ok:
                        action_log.append(f"{C}⚡ EXEC SCRIPT {short}{X}")
                        add_log(f"Auto Execute Script ({short}): {exec_msg}")
            if (
                cfg["webhook_enabled"]
                and cfg["webhook_url"]
                and (now - last_webhook) >= cfg["webhook_interval"]
            ):
                embeds = build_status_embed(
                    packages,
                    states,
                    cfg["game_id"],
                    rejoin_count,
                    now - start_time,
                    cfg.get("package_accounts"),
                    cfg,
                )
                cap = capture_device_screenshot(max_width=1080, quality=78)
                if cap:
                    img_bytes, img_mime, img_name = cap
                    if embeds and isinstance(embeds[0], dict):
                        embeds[0]["image"] = {"url": f"attachment://{img_name}"}
                    ok = send_webhook(
                        cfg["webhook_url"],
                        "",
                        embeds,
                        image_bytes=img_bytes,
                        image_filename=img_name,
                        image_mime=img_mime,
                    )
                else:
                    ok = send_webhook(cfg["webhook_url"], "", embeds)
                if ok:
                    action_log.append(f"{M}↗ Webhook sent{X}")
                    add_log("Webhook status sent.")
                else:
                    add_log("Webhook send failed.")
                last_webhook = now
            if str(cfg.get("tdat_api_key") or "").strip():
                r_ok, r_data = sync_with_website_relay(cfg, packages, states, now - start_time)
                if r_ok:
                    action_log.append(f"{C}⇄ Relay Synced{X}")
                    cmd = str(r_data.get("command") or "").upper().strip()
                    if cmd == "SHUTDOWN":
                        cleanup_all_pending_dm_sessions()
                        kicked = kick_all_packages(packages)
                        add_log(f"Remote SHUTDOWN command received from Website Hub! Kicked {kicked} packages.")
                        print(f"\n  {R}[!] {tr(cfg, f'Nhận lệnh SHUTDOWN từ Website Hub! Đã đóng {kicked} tab và tắt tool.', f'Received SHUTDOWN command from Website Hub! Closed {kicked} tabs and exiting.')}{X}")
                        sys.stdout.flush()
                        try:
                            notify_website_disconnect(cfg, "shutdown")
                        except Exception:
                            pass
                        anim_exit_tool(cfg, tr(cfg, f"SHUTDOWN từ Website ({kicked} tab)", f"SHUTDOWN from Website ({kicked} tabs)"))
                        sys.exit(0)
                else:
                    action_log.append(f"{R}⇄ Relay Offline{X}")
            sys.stdout.flush()
            time.sleep(cfg["check_delay"])
    except KeyboardInterrupt:
        add_log(f"Stopped Auto Rejoin. Total rejoins: {rejoin_count}")
        print(f"\n  {Y}[!] {tr(cfg, f'Đã dừng. Tổng lần rejoin: {rejoin_count}', f'Stopped. Total rejoins: {rejoin_count}')}{X}")
        time.sleep(0.7)


def setup_game_id(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[2] CÀI ĐẶT GAME ID", "[2] SETUP GAME ID"))
    cur_id = str(cfg.get("game_id") or "")
    cur_name = game_display_name(cur_id, cfg)
    box_row(f"  {W}{tr(cfg, 'Hiện tại', 'Current')} : {G}{cur_name}{X}  {C}({cur_id or '—'}){X}")
    box_mid()
    box_row(f"  {C}1.{X} 2753915549  {G}(Blox Fruits){X}")
    box_row(f"  {C}2.{X} 4520749081  {G}(King Legacy){X}")
    box_row(f"  {C}3.{X} {tr(cfg, 'Nhập ID / Link', 'Enter Place ID / Link')}")
    box_row(f"  {C}0.{X} {tr(cfg, 'Quay lại', 'Back')}")
    box_bot()
    print()
    choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn', 'Select')}: {X}").strip()

    def apply_game(gid: str, label: str = "") -> None:
        cfg["game_id"] = gid
        print(f"{ind()}{C}→ {tr(cfg, 'Đang lấy tên game...', 'Fetching game name...')}{X}")
        anim_spinner(tr(cfg, "Đang tải...", "Loading..."), 0.7)
        name = resolve_game_name(cfg, gid, force=True)
        save_config(cfg)
        shown = name if name != gid else (label or gid)
        add_log(f"Game ID → {gid} ({shown})")
        print(f"{ind()}{G}{shown}{X}")
        print(f"{ind()}{W}Place ID : {C}{gid}{X}")
        time.sleep(1.2)

    if choice == "1":
        apply_game("2753915549", "Blox Fruits")
    elif choice == "2":
        apply_game("4520749081", "King Legacy")
    elif choice == "3":
        print()
        val = input(f"{ind()}{C}❯ {tr(cfg, 'Dán Link hoặc Place ID', 'Paste Link or Place ID')}: {X}").strip()
        parsed = parse_game_input(val)
        if not parsed:
            print(f"{ind()}{R}{tr(cfg, 'Không nhận diện được Game ID.', 'Could not recognize Game ID.')}{X}")
            time.sleep(1.2)
            return
        apply_game(parsed)
    elif choice == "0":
        return
    else:
        print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
        time.sleep(0.8)


def setup_webhook(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[3] BẬT DISCORD WEBHOOK", "[3] ENABLE DISCORD WEBHOOK"))
    if cfg["webhook_url"]:
        box_row(f"  {W}{tr(cfg, 'URL hiện tại', 'Current URL')} : {G}{clip(cfg['webhook_url'], 40)}{X}")
        status = f"{G}{tr(cfg, 'BẬT', 'ON')}{X}" if cfg["webhook_enabled"] else f"{R}{tr(cfg, 'TẮT', 'OFF')}{X}"
        box_row(f"  {W}{tr(cfg, 'Trạng thái', 'Status')}   : {status}")
        box_row(f"  {W}{tr(cfg, 'Gửi mỗi', 'Interval')}      : {G}{tr(cfg, '5 phút', '5 minutes')}{X}")
    else:
        box_row(f"  {Y}{tr(cfg, 'Chưa có Webhook URL', 'No Webhook URL configured')}{X}")
    box_bot()
    print()
    print(f"{ind()}{W}{tr(cfg, 'Nhập URL Webhook Discord (Enter để giữ nguyên)', 'Enter Discord Webhook URL (Enter to keep current)')}{X}")
    val = input(f"{ind()}{C}❯ URL: {X}").strip()
    if not val:
        if cfg["webhook_url"] and cfg["webhook_enabled"]:
            print(f"{ind()}{Y}{tr(cfg, 'Giữ nguyên. Webhook đang BẬT.', 'Kept current. Webhook is ON.')}{X}")
        else:
            print(f"{ind()}{Y}{tr(cfg, 'Không thay đổi.', 'No changes made.')}{X}")
        time.sleep(1.0)
        return
    cfg["webhook_url"] = val
    cfg["webhook_enabled"] = True
    cfg["webhook_interval"] = 300
    save_config(cfg)
    add_log("Webhook URL saved + ENABLED (interval 5m)")
    print(f"{ind()}{G}{tr(cfg, 'Đã lưu URL và BẬT Webhook.', 'Saved URL and ENABLED Webhook.')}{X}")
    spin_label = tr(cfg, "Vui Lòng Đợi Vài Giây {Spin}", "Please Wait A Few Seconds {Spin}")
    result_box: dict[str, bool] = {"ok": False}
    done_evt = threading.Event()

    def _send_test_worker() -> None:
        try:
            sync_webhook_profile(val)
            result_box["ok"] = send_webhook(val, "", build_test_embed(cfg))
        finally:
            done_evt.set()

    threading.Thread(target=_send_test_worker, name="webhook-test-worker", daemon=True).start()
    step = 0
    while not done_evt.is_set():
        anim_spinner_step(spin_label, step)
        step += 1
        done_evt.wait(0.08)
    anim_spinner_clear(spin_label)
    if result_box["ok"]:
        print(f"{ind()}{G}{tr(cfg, 'Gửi test thành công! Kiểm tra Discord.', 'Test sent successfully! Check Discord.')}{X}")
        add_log("Webhook test OK.")
    else:
        print(f"{ind()}{R}[!] {tr(cfg, 'Gửi test thất bại. Kiểm tra URL / mạng.', 'Test failed. Check URL / network.')}{X}")
        add_log("Webhook test failed.")
    time.sleep(1.5)


def config_package(cfg: dict[str, Any]) -> None:
    clear()
    print_banner()
    box_title(tr(cfg, "[5] CẤU HÌNH PACKAGE PREFIX", "[5] CONFIG PACKAGE PREFIX"))
    box_row(f"  {W}{tr(cfg, 'Prefix hiện tại', 'Current Prefix')} : {G}{cfg['package_prefix'] or '*'}{X}")
    selected = cfg.get("packages_to_monitor", [])
    if selected:
        box_row(f"  {W}{tr(cfg, 'Đã chọn', 'Selected')}        : {G}{len(selected)}{X} package(s)")
    box_bot()
    print()
    print(f"{ind()}{W}{tr(cfg, 'Nhập Package Prefix để dò (VD: zam.delta hoặc * cho tất cả)', 'Enter Package Prefix to scan (e.g. zam.delta or * for all)')}{X}")
    val = input(f"{ind()}{C}❯ Prefix: {X}").strip()
    if not val:
        print(f"{ind()}{Y}{tr(cfg, 'Không thay đổi.', 'No changes made.')}{X}")
        time.sleep(0.9)
        return
    prefix = "*" if val.lower() in {"*", "all"} else val
    cfg["package_prefix"] = prefix
    anim_spinner(tr(cfg, "Đang Dò Package {Spin}", "Scanning Packages {Spin}"), 1.2)
    installed, err = list_packages()
    if err:
        print(f"{ind()}{R}[!] {err}{X}")
        save_config(cfg)
        time.sleep(1.3)
        return
    found = match_prefix(installed, prefix)
    if not found:
        print(f"{ind()}{Y}{tr(cfg, 'Không tìm thấy package nào khớp.', 'No matching packages found.')}{X}")
        cfg["packages_to_monitor"] = []
        save_config(cfg)
        time.sleep(1.2)
        return
    print(f"\n  {W}{tr(cfg, 'Tìm thấy', 'Found')} {G}{len(found)}{X} package(s):\n")
    for i, pkg in enumerate(found, 1):
        print(f"{ind()}{C}{i:>3}.{X} {pkg}")
    line()
    print(f"{ind()}{W}{tr(cfg, f'Chọn số (1,3,5)  |  gõ {G}All{W}  |  0 = hủy', f'Select numbers (1,3,5)  |  type {G}All{W}  |  0 = cancel')}{X}")
    sel = input(f"{ind()}{C}❯ {tr(cfg, 'Lựa chọn', 'Selection')}: {X}").strip()
    if sel == "0":
        save_config(cfg)
        print(f"{ind()}{Y}{tr(cfg, 'Đã lưu prefix, chưa chọn package.', 'Saved prefix, no packages selected.')}{X}")
        time.sleep(1.0)
        return
    if sel.lower() in {"all", "tat ca", "tất cả", "*"}:
        selected = found
    else:
        try:
            idxs = [int(p.strip()) for p in sel.split(",") if p.strip()]
            if not idxs or any(i < 1 or i > len(found) for i in idxs):
                raise ValueError
            selected = list(dict.fromkeys(found[i - 1] for i in idxs))
        except ValueError:
            print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid selection.')}{X}")
            time.sleep(1.1)
            return
    cfg["packages_to_monitor"] = selected
    save_config(cfg)
    add_log(f"Prefix='{prefix}' | selected {len(selected)} packages")
    print(f"{ind()}{G}{tr(cfg, f'Đã lưu {len(selected)} package.', f'Saved {len(selected)} packages.')}{X}")
    time.sleep(1.1)


def main_menu() -> None:
    cfg = load_config()
    if str(cfg.get("tdat_api_key") or "").strip():
        sync_with_website_relay(cfg, packages=[], states={}, runtime_sec=0)
    start_website_shutdown_poller(cfg)
    ensure_deps(cfg)
    if not require_discord_membership(cfg):
        return
    while True:
        ok, detail = verify_still_member(cfg, force=False)
        if not ok:
            handle_discord_leave(cfg, detail)
            return
        if str(cfg.get("tdat_api_key") or "").strip():
            try:
                r_ok, r_data = sync_with_website_relay(cfg, packages=[], states={}, runtime_sec=0)
                if r_ok and str(r_data.get("command") or "").upper().strip() == "SHUTDOWN":
                    cleanup_all_pending_dm_sessions()
                    pkgs = get_monitored_packages(cfg)
                    kicked = kick_all_packages(pkgs)
                    add_log(f"Remote SHUTDOWN (main menu). Kicked {kicked}.")
                    try:
                        notify_website_disconnect(cfg, "shutdown")
                    except Exception:
                        pass
                    anim_exit_tool(cfg, tr(cfg, f"Website gửi lệnh TẮT TOOL ({kicked} tab)", f"Website sent SHUTDOWN ({kicked} tabs)"))
                    sys.exit(0)
            except Exception as exc:
                add_log(f"Hub poll (menu) error: {exc}")
        clear()
        print_banner()
        box_title(tr(cfg, "MENU CHÍNH", "MAIN MENU"))
        box_row(f"  {C}{B}{tr(cfg, 'STT', 'NO')}{X}   {W}{B}{tr(cfg, 'CHỨC NĂNG', 'FEATURES')}{X}")
        box_mid()
        box_row(f"  {G}1{X}    {tr(cfg, 'Bắt Đầu Auto Rejoin', 'Start Auto Rejoin')}")
        box_row(f"  {G}2{X}    {tr(cfg, 'Cài Đặt Game ID', 'Setup Game ID')}")
        box_row(f"  {G}3{X}    {tr(cfg, 'Bật Discord Webhook', 'Enable Discord Webhook')}")
        box_row(f"  {G}4{X}    {tr(cfg, 'Quản Lý Cookie', 'Manage Cookies')}")
        box_row(f"  {G}5{X}    {tr(cfg, 'Cấu Hình Package Prefix', 'Config Package Prefix')}")
        box_row(f"  {G}6{X}    {tr(cfg, 'Bảo Vệ Account', 'Account Protection')}")
        box_row(f"  {G}7{X}    {tr(cfg, 'Tự Động Chạy Script', 'Auto Execute Script')}")
        box_row(f"  {G}8{X}    {tr(cfg, 'Xoá Cache Package', 'Clear Package Caches')}")
        box_row(f"  {G}9{X}    {tr(cfg, 'Mở Tất Cả Tab (Không Rejoin)', 'Open All Tabs (No Rejoin)')}")
        box_row(f"  {G}10{X}   {tr(cfg, 'Cấu Hình Delay Mở Tab', 'Config Tab Open Delay')}")
        box_row(f"  {G}11{X}   {tr(cfg, 'Logout & Xoá Cookie Package', 'Logout & Wipe Package Cookie')}")
        box_row(f"  {G}12{X}   {tr(cfg, 'Giới Hạn RAM - CPU', 'Limit RAM - CPU')}")
        box_row(f"  {G}13{X}   {tr(cfg, 'Ngôn Ngữ (Tiếng Việt / English)', 'Language (Vietnamese / English)')}")
        box_row(f"  {G}14{X}   {tr(cfg, 'Lưu Cấu Hình', 'Save Config')}")
        box_row(f"  {G}15{X}   {tr(cfg, 'Dán Cấu Hình / Paste Config', 'Paste Config')}")
        box_row(f"  {R}0{X}    {tr(cfg, 'Thoát', 'Exit')}")
        box_mid()
        gname = game_display_name(str(cfg.get("game_id") or ""), cfg)
        prefix = str(cfg.get("package_prefix") or "*")
        n_pkg = len(cfg.get("packages_to_monitor", []))
        tdel = int(cfg.get("tab_open_delay", 3))
        lang_tag = str(cfg.get("language", "vi")).upper()
        hub_on = bool(_HUB_CONNECTED and str(cfg.get("tdat_api_key") or "").strip())
        disc_on = bool(str(cfg.get("discord_username") or "").strip() and cfg.get("discord_verified"))
        box_row(
            f"  {W}Discord{X} {status_dot(disc_on)}  "
            f"{W}Root{X} {status_dot(has_root())}  "
            f"{W}Lang{X} {C}{lang_tag}{X}"
        )
        box_row(
            f"  {W}Game{X} {G}{clip(gname, 14)}{X}  "
            f"{W}Pkg{X} {G}{n_pkg}{X}  "
            f"{W}WH{X} {status_dot(bool(cfg.get('webhook_enabled') and cfg.get('webhook_url')))}  "
            f"{W}AP{X} {status_dot(bool(cfg.get('account_protect_enabled')))}"
        )
        box_row(
            f"  {W}Prefix{X} {G}{clip(prefix, 12)}{X}  "
            f"{W}Delay{X} {G}{tdel}s{X}  "
            f"{W}Limit{X} {status_dot(bool(cfg.get('resource_limit', {}).get('enabled')))}  "
            f"{W}Hub{X} {status_dot(hub_on)}"
        )
        box_bot()
        print()
        choice = input(f"{ind()}{C}❯ {tr(cfg, 'Chọn chức năng', 'Select option')}: {X}").strip()
        if choice in {"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15"}:
            anim_spinner(tr(cfg, "Đang tải...", "Loading..."), 0.45)
        if choice == "1":
            start_auto_rejoin(cfg)
        elif choice == "2":
            setup_game_id(cfg)
        elif choice == "3":
            setup_webhook(cfg)
        elif choice == "4":
            setup_roblox_login(cfg)
        elif choice == "5":
            config_package(cfg)
        elif choice == "6":
            setup_account_protect(cfg)
        elif choice == "7":
            setup_auto_execute_script(cfg)
        elif choice == "8":
            menu_clear_cache(cfg)
        elif choice == "9":
            open_all_tabs(cfg)
        elif choice == "10":
            setup_tab_delay(cfg)
        elif choice == "11":
            menu_logout_packages(cfg)
        elif choice == "12":
            setup_resource_limit(cfg)
        elif choice == "13":
            setup_language(cfg)
        elif choice == "14":
            save_all_config_menu(cfg)
        elif choice == "15":
            paste_and_apply_config_menu(cfg)
        elif choice == "0":
            cleanup_all_pending_dm_sessions()
            save_config(cfg)
            if _HUB_CONNECTED and str(cfg.get("tdat_api_key") or "").strip():
                notify_website_disconnect(cfg, "exit")
            anim_exit_tool(cfg)
            break
        else:
            print(f"{ind()}{R}{tr(cfg, 'Lựa chọn không hợp lệ.', 'Invalid choice.')}{X}")
            time.sleep(0.7)


if __name__ == "__main__":
    try:
        main_menu()
    except (EOFError, BrokenPipeError):
        cleanup_all_pending_dm_sessions()
        anim_exit_tool(None, "EOF / Pipe closed")
    except KeyboardInterrupt:
        cleanup_all_pending_dm_sessions()
        try:
            _cfg = load_config()
            if str(_cfg.get("tdat_api_key") or "").strip():
                notify_website_disconnect(_cfg, "interrupt")
            anim_exit_tool(_cfg, "Ctrl+C")
        except Exception:
            anim_exit_tool(None, "Ctrl+C")
