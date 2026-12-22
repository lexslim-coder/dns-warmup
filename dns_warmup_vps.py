#!/usr/bin/env python3
import http.server
import hmac
import socketserver
import json
import socket
import struct
import random
import time
import threading
import os
import re
import signal
import sys
from collections import deque, Counter
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, parse_qs

# ===== БАЗОВЫЕ ПАРАМЕТРЫ СЕТИ =====
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8088
DNS_SERVER = "127.0.0.1"
DNS_PORT = 53

# ===== ДОСТУП К ПАНЕЛИ =====
# Токен доступа к /api/*. Пусто = авторизация отключена (в логе при старте будет WARN).
# Инсталлятор генерирует случайный токен и подставляет сюда; панель запросит его при первом открытии.
AUTH_TOKEN=""

QUERYLOG_PATH = "/opt/AdGuardHome/data/querylog.json"
DB_FILE = "/opt/dns-warmup/db.json"
STATE_FILE = "/opt/dns-warmup/state.json"
LOG_FILE = "/opt/dns-warmup/events.log"

LOG_MAX_BYTES = 1024 * 1024
LOG_BACKUPS = 2
EVENT_BUF_MAX = 500
HEARTBEAT_INTERVAL = 900

LOG_LEVELS = {"DEBUG": 10, "INFO": 20, "WARN": 30, "ERROR": 40}
EVENT_LINE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \[([A-Z]+)\s*\] \[([a-z]+)\] (.*)$")

ALLOWED_PROTOCOLS = {"doh", "dot", "doq"}
HIT_DEDUP_SECONDS = 2
INITIAL_TAIL_BYTES = 4 * 1024 * 1024
REREAD_TAIL_BYTES = 16 * 1024 * 1024
LOG_POLL_INTERVAL = 10
QUARANTINE_TTL = 7200
TICK_INTERVAL = 5
DEFAULT_REFRESH = 300
FAIL_RETRY = 180
WORKERS = 3
SAVE_INTERVAL = 30

ALL_QTYPES = {"A": 1, "AAAA": 28, "HTTPS": 65}
QTYPE_ORDER = ("A", "HTTPS", "AAAA")
RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DEFAULT_SETTINGS = {
    "max_domains": 300,
    "min_hits": 3,
    "min_refresh": 30,
    "max_refresh": 1800,
    "stale_days": 14,
    "quarantine_max": 600,
    "eco_mode": False,
    "eco_hours": 12,
    "capture_enabled": True,
    "enabled_types": {"A": True, "HTTPS": True, "AAAA": False},
    "allowed_cids": "",
    "log_level": "INFO",
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})?$")

IGNORE_SUFFIXES = (
    ".in-addr.arpa", ".ip6.arpa", ".local", ".lan", ".home.arpa", ".localhost",
    ".googlevideo.com", ".like.video", ".inner-active.mobi", ".inner_active.mobi",
    ".appmetrica.yandex.net"
)
IGNORE_SUBSTR = (
    "msftconnecttest", "msftncsi", "connectivitycheck",
    "doubleclick", "googlesyndication", "google-analytics",
    "googletagmanager", "googleadservices", "app-measurement",
    "crashlytics", "firebaselogging", "ephemeralcounters",
    "clck.yandex", "mc.yandex", "an.yandex", "error-hub",
    "pagead", "adservice", "api-statist", "dr.yandex.net",
    "sage-collector", "inner-active", "inner_active",
    "appmetrica", "timing.ott.yandex.net", "log.strm.yandex.ru",
    "dht.anacrolix.link", "router.bittorrent.cloud"
)
IGNORE_LABELS = {
    "ad", "ads", "metrics", "analytics", "telemetry",
    "tracker", "tracking", "pixel", "beacon", "captive",
    "sentry", "collector", "statist"
}
IGNORE_PATTERNS = (
    re.compile(r"^rr?\d+---sn-[a-z0-9-]+\."),
    re.compile(r"^vkvd\d+\.okcdn\.ru$"),
    re.compile(r"^sun\d+-\d+\.userapi\.com$"),
    re.compile(r"^ext-strm-[a-z0-9-]+\.strm\.yandex\.net$"),
)

lock = threading.Lock()
log_lock = threading.Lock()
event_lock = threading.Lock()
stop_event = threading.Event()
dirty = False

event_buf = deque(maxlen=EVENT_BUF_MAX)
event_seq = 0
current_log_level = "INFO"
prev_log_active = None

db = {}
quarantine = {}
ignore_list = []
settings = json.loads(json.dumps(DEFAULT_SETTINGS))
hourly = {}
cid_stats = {}
upstream_stats = {}
slow_domains = {}
elapsed_samples = deque(maxlen=4000)
warmup_ts = deque(maxlen=5000)
opt30_ts = deque(maxlen=5000)

log_inode = None
log_offset = 0
log_mtime = 0

stats = {
    "running": False,
    "rereading": False,
    "paused": False,
    "last_run": "Ещё не запускался",
    "last_batch": 0,
    "duration_s": 0.0,
    "auto_added": 0,
    "evicted_count": 0,
    "filtered_skipped": 0,
    "opt30_total": 0,
    "log_active": False,
    "log_lines": 0,
}


def _norm_log_level(raw, fallback="INFO"):
    s = str(raw or "").strip().upper()
    if s == "WARNING":
        s = "WARN"
    return s if s in LOG_LEVELS else fallback


def _write_log_line(line):
    try:
        parent = os.path.dirname(LOG_FILE)
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) >= LOG_MAX_BYTES:
            for i in range(LOG_BACKUPS, 0, -1):
                src_p = f"{LOG_FILE}.{i - 1}" if i > 1 else LOG_FILE
                dst_p = f"{LOG_FILE}.{i}"
                if os.path.exists(src_p):
                    os.replace(src_p, dst_p)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def log_event(lvl, cat, msg):
    global event_seq
    lvl_n = _norm_log_level(lvl, "INFO")
    if LOG_LEVELS.get(lvl_n, 20) < LOG_LEVELS.get(current_log_level, 20):
        return
    clean_msg = str(msg).replace("\r", " ").replace("\n", " | ").strip()
    cat_n = str(cat or "sys").strip().lower()[:16] or "sys"
    ts_str = time.strftime("%Y-%m-%d %H:%M:%S")
    epoch = int(time.time())
    line = f"{ts_str} [{lvl_n:<5}] [{cat_n}] {clean_msg}"
    with event_lock:
        event_seq += 1
        event_buf.appendleft({
            "id": event_seq,
            "ts": ts_str,
            "epoch": epoch,
            "lvl": lvl_n,
            "cat": cat_n,
            "msg": clean_msg,
        })
        _write_log_line(line)
    stream = sys.stderr if lvl_n in ("WARN", "ERROR") else sys.stdout
    try:
        print(line, file=stream, flush=True)
    except Exception:
        pass


def load_events_from_disk():
    global event_seq
    paths = [f"{LOG_FILE}.{i}" for i in range(LOG_BACKUPS, 0, -1)] + [LOG_FILE]
    lines = []
    for p in paths:
        if not os.path.exists(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                lines.extend(f.read().splitlines())
        except OSError:
            continue
    tail = lines[-EVENT_BUF_MAX:]
    with event_lock:
        event_buf.clear()
        for raw in tail:
            m = EVENT_LINE_RE.match(raw)
            if not m:
                continue
            ts_str, lvl, cat, msg = m.group(1), m.group(2), m.group(3), m.group(4)
            lvl_n = _norm_log_level(lvl, "INFO")
            try:
                epoch = int(time.mktime(time.strptime(ts_str, "%Y-%m-%d %H:%M:%S")))
            except Exception:
                epoch = 0
            event_seq += 1
            event_buf.appendleft({
                "id": event_seq,
                "ts": ts_str,
                "epoch": epoch,
                "lvl": lvl_n,
                "cat": cat,
                "msg": msg,
            })


def get_events_summary():
    with event_lock:
        warns = 0
        errs = 0
        last_err = None
        last_warn = None
        for ev in event_buf:
            if ev["lvl"] == "ERROR":
                errs += 1
                if last_err is None:
                    last_err = f"{ev['ts']} [{ev['cat']}] {ev['msg']}"
            elif ev["lvl"] == "WARN":
                warns += 1
                if last_warn is None:
                    last_warn = f"{ev['ts']} [{ev['cat']}] {ev['msg']}"
        return {
            "warn_count": warns,
            "err_count": errs,
            "last_error": last_err,
            "last_warn": last_warn,
            "total_buf": len(event_buf),
        }


def get_log_size_bytes():
    total = 0
    for i in range(0, LOG_BACKUPS + 1):
        p = LOG_FILE if i == 0 else f"{LOG_FILE}.{i}"
        try:
            if os.path.exists(p):
                total += os.path.getsize(p)
        except OSError:
            pass
    return total


def clear_all_logs():
    with event_lock:
        event_buf.clear()
        for i in range(0, LOG_BACKUPS + 1):
            p = LOG_FILE if i == 0 else f"{LOG_FILE}.{i}"
            try:
                if os.path.exists(p):
                    os.remove(p)
            except OSError:
                pass


def _set_log_active(active, reason=""):
    global prev_log_active
    stats["log_active"] = bool(active)
    if prev_log_active is None:
        if not active:
            log_event("WARN", "log", f"Query Log недоступен при запуске: {reason or QUERYLOG_PATH}")
        else:
            log_event("INFO", "log", f"Query Log подключён: {QUERYLOG_PATH}")
    elif prev_log_active != active:
        if active:
            log_event("INFO", "log", f"Query Log снова доступен: {QUERYLOG_PATH}")
        else:
            log_event("WARN", "log", f"Query Log стал недоступен: {reason or QUERYLOG_PATH}")
    prev_log_active = bool(active)


def clamp_int(val, lo, hi, fallback):
    try:
        v = int(val)
    except Exception:
        return fallback
    return max(lo, min(hi, v))


def sanitize_settings(raw, cur):
    out = json.loads(json.dumps(cur))
    if not isinstance(raw, dict):
        return out
    if "max_domains" in raw:
        out["max_domains"] = clamp_int(raw["max_domains"], 10, 2000, out["max_domains"])
    if "min_hits" in raw:
        out["min_hits"] = clamp_int(raw["min_hits"], 1, 100, out["min_hits"])
    if "min_refresh" in raw:
        out["min_refresh"] = clamp_int(raw["min_refresh"], 10, 600, out["min_refresh"])
    if "max_refresh" in raw:
        out["max_refresh"] = clamp_int(raw["max_refresh"], max(out["min_refresh"], 60), 86400, out["max_refresh"])
    else:
        out["max_refresh"] = max(out["max_refresh"], out["min_refresh"])
    if "stale_days" in raw:
        out["stale_days"] = clamp_int(raw["stale_days"], 0, 365, out["stale_days"])
    if "quarantine_max" in raw:
        out["quarantine_max"] = clamp_int(raw["quarantine_max"], 50, 5000, out["quarantine_max"])
    if "eco_mode" in raw:
        out["eco_mode"] = bool(raw["eco_mode"])
    if "eco_hours" in raw:
        out["eco_hours"] = clamp_int(raw["eco_hours"], 1, 720, out["eco_hours"])
    if "capture_enabled" in raw:
        out["capture_enabled"] = bool(raw["capture_enabled"])
    if "log_level" in raw:
        out["log_level"] = _norm_log_level(raw["log_level"], out.get("log_level", "INFO"))
    if "allowed_cids" in raw:
        parts = [p.strip() for p in str(raw["allowed_cids"] or "").split(",") if p.strip()]
        out["allowed_cids"] = ", ".join(dict.fromkeys(parts))
    if isinstance(raw.get("enabled_types"), dict):
        et = dict(out["enabled_types"])
        for t in QTYPE_ORDER:
            if t in raw["enabled_types"]:
                et[t] = bool(raw["enabled_types"][t])
        if any(et.values()):
            out["enabled_types"] = et
    return out


def parse_allowed_cids(s):
    parts = {p.strip() for p in str(s or "").split(",") if p.strip()}
    return parts if parts else None


def normalize_ignore_item(raw):
    s = str(raw or "").strip().lower().strip(".")
    if not s or len(s) < 2 or len(s) > 253:
        return None
    if not re.match(r"^[a-z0-9.-]+$", s):
        return None
    return s


def is_user_ignored(d, ig_list):
    for p in ig_list:
        if "." in p:
            if d == p or d.endswith("." + p):
                return True
        else:
            if p in d:
                return True
    return False


def valid_domain_static(raw):
    d = str(raw).strip().lower().rstrip(".")
    if not d or len(d) < 4 or len(d) > 253 or d == "localhost":
        return None
    if d.endswith(IGNORE_SUFFIXES):
        return None
    if not DOMAIN_RE.match(d):
        return None
    if any(bad in d for bad in IGNORE_SUBSTR):
        return None
    if set(d.split(".")) & IGNORE_LABELS:
        return None
    if any(p.search(d) for p in IGNORE_PATTERNS):
        return None
    return d


def root_zone(d):
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


def parse_ts(raw):
    m = TS_RE.match(str(raw or ""))
    if not m:
        return int(time.time())
    dt_str = m.group(1) + "T" + m.group(2)
    tz = m.group(3)
    try:
        dt = datetime.strptime(dt_str, "%Y-%m-%dT%H:%M:%S")
        if not tz or tz == "Z":
            return int(dt.replace(tzinfo=timezone.utc).timestamp())
        sign = 1 if tz[0] == "+" else -1
        hh, mm = int(tz[1:3]), int(tz[4:6])
        off = timezone(timedelta(hours=sign * hh, minutes=sign * mm))
        return int(dt.replace(tzinfo=off).timestamp())
    except Exception:
        return int(time.time())


def new_type_state():
    return {
        "ok": None,
        "ms": None,
        "ms_sum": 0,
        "ms_count": 0,
        "ttl": None,
        "next_run": 0,
        "note": ""
    }


def _new_hour_bucket():
    return {
        "tot": 0, "hits": 0, "misses": 0, "filt": 0,
        "ms_sum": 0.0, "ms_cnt": 0,
        "hit_ms_sum": 0.0, "hit_ms_cnt": 0,
        "miss_ms_sum": 0.0, "miss_ms_cnt": 0,
        "opt30": 0,
    }


def _get_hour_bucket_locked(ts):
    key = str((int(ts) // 3600) * 3600)
    b = hourly.get(key)
    if b is None:
        b = _new_hour_bucket()
        hourly[key] = b
    return b


def is_domain_sleeping(info, now, cur_settings):
    if not cur_settings.get("eco_mode"):
        return False
    if info.get("pinned"):
        return False
    return (now - info.get("last_seen", 0)) > cur_settings.get("eco_hours", 12) * 3600


def _skip_dns_name(buf, offset):
    n = len(buf)
    steps = 0
    while offset < n and steps < 128:
        steps += 1
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            if offset + 2 > n:
                raise ValueError("truncated pointer")
            return offset + 2
        if length > 63:
            raise ValueError("invalid label length")
        offset += 1 + length
    raise ValueError("bad dns name")


def _parse_soa_min(buf, rdata_start, rdlen):
    end = rdata_start + rdlen
    if end > len(buf):
        return None
    pos = _skip_dns_name(buf, rdata_start)
    pos = _skip_dns_name(buf, pos)
    if pos + 20 > end:
        return None
    _, _, _, _, soa_min = struct.unpack("!IIIII", buf[pos:pos + 20])
    return soa_min


def _recv_exact(sock, n, deadline):
    buf = bytearray()
    while len(buf) < n:
        rem = deadline - time.perf_counter()
        if rem <= 0:
            raise socket.timeout()
        sock.settimeout(rem)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("tcp closed")
        buf.extend(chunk)
    return bytes(buf)


def _extract_soa_neg_ttl(resp, pos, nscount):
    neg_ttls = []
    for _ in range(nscount):
        if pos >= len(resp):
            break
        pos = _skip_dns_name(resp, pos)
        if pos + 10 > len(resp):
            break
        atype, _, rr_ttl, rdlen = struct.unpack("!HHIH", resp[pos:pos + 10])
        rdata_start = pos + 10
        pos = rdata_start + rdlen
        if atype == 6:
            soa_min = _parse_soa_min(resp, rdata_start, rdlen)
            neg_ttls.append(min(rr_ttl, soa_min) if soa_min is not None else rr_ttl)
    return min(neg_ttls) if neg_ttls else None


def dns_query(domain, qtype="A", server=DNS_SERVER, port=DNS_PORT, timeout=2.5):
    qtype_num = ALL_QTYPES.get(qtype, 1)
    qid = random.randint(0, 65535)
    # EDNS0 OPT (type 41, UDP payload 4096) -> ARCOUNT=1
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    edns = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    pkt = header + qname + struct.pack("!HH", qtype_num, 1) + edns
    t0 = time.perf_counter()
    deadline = t0 + timeout
    resp = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(pkt, (server, port))
            while True:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    raise socket.timeout()
                s.settimeout(rem)
                data, _ = s.recvfrom(4096)
                if len(data) < 12:
                    continue
                rid, flags = struct.unpack("!HH", data[:4])
                if rid != qid:
                    continue
                resp = data
                break
        if flags & 0x0200:
            # TC=1: ответ усечён, повторяем запрос по TCP
            log_event("DEBUG", "warmup", f"TCP fallback (TC=1) для {domain} ({qtype})")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ts:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    raise socket.timeout()
                ts.settimeout(rem)
                ts.connect((server, port))
                ts.sendall(struct.pack("!H", len(pkt)) + pkt)
                rlen = struct.unpack("!H", _recv_exact(ts, 2, deadline))[0]
                if rlen < 12:
                    ms = int(round((time.perf_counter() - t0) * 1000))
                    return False, ms, None, "TCPERR"
                resp = _recv_exact(ts, rlen, deadline)
                rid, flags = struct.unpack("!HH", resp[:4])
                if rid != qid:
                    ms = int(round((time.perf_counter() - t0) * 1000))
                    return False, ms, None, "TCPERR"

        ms = int(round((time.perf_counter() - t0) * 1000))
        _, flags, qdcount, ancount, nscount, _ = struct.unpack("!HHHHHH", resp[:12])
        rcode = flags & 0x0F
        if rcode not in (0, 3):
            return False, ms, None, RCODE_NAMES.get(rcode, f"RCODE{rcode}")
        pos = 12
        for _ in range(qdcount):
            pos = _skip_dns_name(resp, pos) + 4
            if pos > len(resp):
                return True, ms, None, ("NXDOMAIN" if rcode == 3 else "ok")
        ttls = []
        for _ in range(ancount):
            if pos >= len(resp):
                break
            pos = _skip_dns_name(resp, pos)
            if pos + 10 > len(resp):
                break
            atype, _, ttl, rdlen = struct.unpack("!HHIH", resp[pos:pos + 10])
            pos += 10 + rdlen
            if rcode == 0 and atype in (qtype_num, 5) and ttl >= 0:
                ttls.append(ttl)
        if rcode == 3:
            neg_ttl = _extract_soa_neg_ttl(resp, pos, nscount)
            return True, ms, neg_ttl, "NXDOMAIN"
        if ttls:
            return True, ms, min(ttls), "ok"
        neg_ttl = _extract_soa_neg_ttl(resp, pos, nscount)
        return True, ms, neg_ttl, "nodata"
    except socket.timeout:
        ms = int(round((time.perf_counter() - t0) * 1000))
        return False, ms, None, "TIMEOUT"
    except Exception:
        ms = int(round((time.perf_counter() - t0) * 1000))
        return False, ms, None, "SOCKERR"


def atomic_write(path, content):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(content)
    os.replace(tmp, path)


def save_all_locked(force=False):
    global dirty
    if not dirty and not force:
        return
    try:
        atomic_write(DB_FILE, json.dumps(db, ensure_ascii=False))
        st_save = {
            "paused": stats["paused"],
            "last_run": stats["last_run"],
            "last_batch": stats["last_batch"],
            "duration_s": stats["duration_s"],
            "auto_added": stats["auto_added"],
            "evicted_count": stats["evicted_count"],
            "filtered_skipped": stats["filtered_skipped"],
            "opt30_total": stats["opt30_total"],
            "log_inode": log_inode,
            "log_offset": log_offset,
            "settings": settings,
            "ignore_list": ignore_list,
            "hourly": hourly,
            "cid_stats": cid_stats,
            "upstream_stats": upstream_stats,
            "slow_domains": slow_domains,
        }
        atomic_write(STATE_FILE, json.dumps(st_save, ensure_ascii=False))
        dirty = False
    except Exception as e:
        log_event("ERROR", "sys", f"Ошибка сохранения state/db: {e}")


def load_all():
    global db, log_inode, log_offset, settings, ignore_list, hourly, cid_stats, upstream_stats, slow_domains, current_log_level
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                saved = json.load(f)
            for k in ("paused", "last_run", "last_batch", "duration_s", "auto_added", "evicted_count", "filtered_skipped", "opt30_total"):
                if k in saved:
                    stats[k] = saved[k]
            log_inode = saved.get("log_inode")
            log_offset = int(saved.get("log_offset", 0) or 0)
            if isinstance(saved.get("settings"), dict):
                settings = sanitize_settings(saved["settings"], DEFAULT_SETTINGS)
                current_log_level = _norm_log_level(settings.get("log_level", "INFO"))
            if isinstance(saved.get("ignore_list"), list):
                cleaned = []
                for x in saved["ignore_list"]:
                    nx = normalize_ignore_item(x)
                    if nx and nx not in cleaned:
                        cleaned.append(nx)
                ignore_list = cleaned
            if isinstance(saved.get("hourly"), dict):
                hourly = saved["hourly"]
            if isinstance(saved.get("cid_stats"), dict):
                cid_stats = saved["cid_stats"]
            if isinstance(saved.get("upstream_stats"), dict):
                upstream_stats = saved["upstream_stats"]
            if isinstance(saved.get("slow_domains"), dict):
                slow_domains = saved["slow_domains"]
        except Exception as e:
            log_event("ERROR", "sys", f"Ошибка чтения state.json: {e}")
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                db = loaded
        except Exception as e:
            log_event("ERROR", "sys", f"Ошибка чтения db.json: {e}")
            db = {}
    with lock:
        now = int(time.time())
        for info in db.values():
            info["hide_top"] = bool(info.get("hide_top", False))
            info["paused"] = bool(info.get("paused", False))
            info.setdefault("last_hit_ts", info.get("last_seen", 0))
            if not isinstance(info.get("types"), dict) or not info["types"]:
                info["types"] = {"A": new_type_state()}
        prune_analytics_locked(now)
        prune_locked(now, need_slot=False)


def prune_analytics_locked(now):
    cutoff = (now // 3600 - 48) * 3600
    for k in [k for k in hourly if int(k) < cutoff]:
        del hourly[k]
    if len(slow_domains) > 400:
        keep = sorted(slow_domains.items(), key=lambda kv: kv[1].get("last_seen", 0), reverse=True)[:200]
        slow_domains.clear()
        slow_domains.update(keep)
    if len(cid_stats) > 60:
        keep = sorted(cid_stats.items(), key=lambda kv: kv[1].get("tot", 0), reverse=True)[:40]
        cid_stats.clear()
        cid_stats.update(keep)
    if len(upstream_stats) > 60:
        keep = sorted(upstream_stats.items(), key=lambda kv: kv[1].get("cnt", 0), reverse=True)[:40]
        upstream_stats.clear()
        upstream_stats.update(keep)
    while elapsed_samples and elapsed_samples[0][0] < now - 86400:
        elapsed_samples.popleft()


def prune_quarantine_locked(now, need_slot=False):
    q_max = settings["quarantine_max"]
    expired = [d for d, q in quarantine.items() if now - q["last_seen"] > QUARANTINE_TTL]
    for d in expired:
        del quarantine[d]
    target = max(0, q_max - 1) if need_slot else q_max
    while len(quarantine) > target:
        victim = min(quarantine.items(), key=lambda kv: (kv[1]["hits"], kv[1]["last_seen"]))[0]
        del quarantine[victim]


def prune_locked(now, need_slot=False):
    global dirty
    evicted_names = []
    stale_days = settings["stale_days"]
    max_dom = settings["max_domains"]
    if stale_days > 0:
        cutoff = now - stale_days * 86400
        stale = [d for d, info in db.items() if not info.get("pinned") and info.get("last_seen", now) < cutoff]
        for d in stale:
            del db[d]
            evicted_names.append(d)
    target = max(0, max_dom - 1) if need_slot else max_dom
    while len(db) > target:
        candidates = [(d, info) for d, info in db.items() if not info.get("pinned")]
        if not candidates:
            break
        victim = min(
            candidates,
            key=lambda kv: (kv[1].get("hits", 0), kv[1].get("last_seen", 0), kv[1].get("added", 0))
        )[0]
        del db[victim]
        evicted_names.append(victim)
    removed = len(evicted_names)
    if removed:
        stats["evicted_count"] += removed
        dirty = True
        if removed == 1:
            log_event("INFO", "domain", f"Вытеснен домен (LRU/давность): {evicted_names[0]}")
        else:
            sample = ", ".join(evicted_names[:4])
            tail = "…" if removed > 4 else ""
            log_event("INFO", "domain", f"Вытеснено доменов: {removed} ({sample}{tail})")
    return removed


def touch_domain_locked(d, qtype="A", source="querylog", ts=None, force_promote=False):
    global dirty
    now = int(ts) if ts is not None else int(time.time())
    et = settings["enabled_types"]
    if d in db:
        info = db[d]
        if now > info.get("last_seen", 0):
            info["last_seen"] = now
        if qtype in ALL_QTYPES and (source == "manual" or et.get(qtype, False)):
            if qtype not in info["types"]:
                info["types"][qtype] = new_type_state()
                dirty = True
        if source == "querylog":
            prev_hit = info.get("last_hit_ts", 0)
            if now - prev_hit > HIT_DEDUP_SECONDS:
                info["hits"] = info.get("hits", 0) + 1
                info["last_hit_ts"] = now
                dirty = True
        elif source == "manual":
            info["pinned"] = True
            info["paused"] = False
            info["source"] = "manual"
            for tstate in info["types"].values():
                tstate["next_run"] = 0
            dirty = True
            log_event("INFO", "domain", f"Домен закреплён и обновлён вручную: {d}")
        quarantine.pop(d, None)
        return True, None

    if source == "querylog" and not force_promote:
        if not settings["capture_enabled"]:
            return True, None
        if not et.get(qtype, False):
            return True, None
        q = quarantine.get(d)
        if q:
            if now > q["last_seen"]:
                q["last_seen"] = now
            q["types"].add(qtype)
            if now - q["last_hit_ts"] > HIT_DEDUP_SECONDS:
                q["hits"] += 1
                q["last_hit_ts"] = now
        else:
            if len(quarantine) >= settings["quarantine_max"]:
                prune_quarantine_locked(now, need_slot=True)
            q = {
                "hits": 1,
                "first_seen": now,
                "last_seen": now,
                "last_hit_ts": now,
                "types": {qtype}
            }
            quarantine[d] = q
        if q["hits"] < settings["min_hits"]:
            return True, None
        del quarantine[d]
        init_hits = q["hits"]
        init_added = q["first_seen"]
        init_types = {t: new_type_state() for t in q["types"] if et.get(t, False)}
        if not init_types:
            return True, None
    elif force_promote:
        q = quarantine.pop(d, None)
        init_hits = q["hits"] if q else 0
        init_added = q["first_seen"] if q else now
        raw_types = q["types"] if q else {"A"}
        init_types = {t: new_type_state() for t in raw_types if et.get(t, False)}
        if not init_types:
            active = [t for t in QTYPE_ORDER if et.get(t, False)]
            init_types = {(active[0] if active else "A"): new_type_state()}
        source = "manual"
    else:
        quarantine.pop(d, None)
        init_hits = 0
        init_added = now
        active = [t for t in QTYPE_ORDER if et.get(t, False)]
        init_types = {t: new_type_state() for t in (active if active else ["A"])}

    prune_locked(now, need_slot=True)
    if len(db) >= settings["max_domains"]:
        log_event("WARN", "domain", f"Не добавлен {d}: все {settings['max_domains']} слотов заняты закреплёнными доменами")
        return False, "Список заполнен закреплёнными доменами"
    db[d] = {
        "added": init_added,
        "last_seen": now,
        "last_hit_ts": now,
        "hits": init_hits,
        "pinned": (source == "manual"),
        "hide_top": False,
        "paused": False,
        "source": source,
        "types": init_types
    }
    t_str = ",".join(sorted(init_types.keys()))
    if source == "querylog":
        stats["auto_added"] += 1
        log_event("INFO", "domain", f"Автодобавлен: {d} (откр.: {init_hits}, типы: {t_str})")
    elif force_promote:
        log_event("INFO", "domain", f"Перенесён из карантина и закреплён: {d} (откр.: {init_hits}, типы: {t_str})")
    else:
        log_event("INFO", "domain", f"Добавлен вручную и закреплён: {d} (типы: {t_str})")
    dirty = True
    return True, None


def touch_domain(raw_domain, qtype="A", source="manual"):
    d = valid_domain_static(raw_domain)
    if not d:
        return False, "Домен не прошёл проверку или попал во встроенный фильтр"
    with lock:
        if source == "querylog" and is_user_ignored(d, ignore_list):
            return False, "Домен в игнор-листе"
        ok, err = touch_domain_locked(d, qtype=qtype, source=source, ts=int(time.time()))
        if ok and source == "manual":
            save_all_locked(force=True)
        return ok, err


def ingest_record_locked(rec, now_i, cids_filter):
    global dirty
    if not isinstance(rec, dict):
        return
    ip = str(rec.get("IP", "")).strip()
    if ip in ("", "127.0.0.1", "::1"):
        return
    cp = str(rec.get("CP", "")).strip().lower()
    if ALLOWED_PROTOCOLS and cp not in ALLOWED_PROTOCOLS:
        return
    cid = str(rec.get("CID", "")).strip() or ip
    if cids_filter is not None and str(rec.get("CID", "")).strip() not in cids_filter:
        return

    res = rec.get("Result")
    is_filtered = isinstance(res, dict) and res.get("IsFiltered") is True
    is_rewrite = isinstance(res, dict) and res.get("Reason") in (9, 10, 11)
    upstream = str(rec.get("Upstream", "") or "").strip()
    cached_flag = rec.get("Cached")
    has_answer = bool(rec.get("Answer"))
    if cached_flag is True:
        is_hit = True
    elif cached_flag is False or upstream:
        is_hit = False
    else:
        is_hit = has_answer and not is_filtered and not is_rewrite

    elapsed_ms = float(rec.get("Elapsed", 0) or 0) / 1_000_000.0
    if elapsed_ms < 0 or elapsed_ms > 60000:
        elapsed_ms = 0.0

    ts = parse_ts(rec.get("T"))
    qh_raw = str(rec.get("QH", "")).strip().lower().rstrip(".")

    if now_i - 48 * 3600 <= ts <= now_i + 300:
        hb = _get_hour_bucket_locked(ts)
        hb["tot"] += 1
        if is_filtered:
            hb["filt"] += 1
        else:
            hb["ms_sum"] += elapsed_ms
            hb["ms_cnt"] += 1
            if is_hit:
                hb["hits"] += 1
                hb["hit_ms_sum"] += elapsed_ms
                hb["hit_ms_cnt"] += 1
            else:
                hb["misses"] += 1
                hb["miss_ms_sum"] += elapsed_ms
                hb["miss_ms_cnt"] += 1
            if ts >= now_i - 86400:
                elapsed_samples.append((ts, elapsed_ms))
            cs = cid_stats.get(cid)
            if cs is None:
                cs = {"tot": 0, "hits": 0, "misses": 0, "ms_sum": 0.0, "ms_cnt": 0}
                cid_stats[cid] = cs
            cs["tot"] += 1
            cs["hits" if is_hit else "misses"] += 1
            cs["ms_sum"] += elapsed_ms
            cs["ms_cnt"] += 1
            if upstream:
                us = upstream_stats.get(upstream)
                if us is None:
                    us = {"cnt": 0, "ms_sum": 0.0, "ms_cnt": 0}
                    upstream_stats[upstream] = us
                us["cnt"] += 1
                us["ms_sum"] += elapsed_ms
                us["ms_cnt"] += 1
            if not is_hit and qh_raw and DOMAIN_RE.match(qh_raw):
                sd = slow_domains.get(qh_raw)
                if sd is None:
                    sd = {"cnt": 0, "ms_sum": 0.0, "ms_max": 0.0, "last_seen": ts}
                    slow_domains[qh_raw] = sd
                sd["cnt"] += 1
                sd["ms_sum"] += elapsed_ms
                if elapsed_ms > sd["ms_max"]:
                    sd["ms_max"] = elapsed_ms
                if ts > sd["last_seen"]:
                    sd["last_seen"] = ts
        dirty = True

    if is_filtered:
        stats["filtered_skipped"] += 1
        return

    qt = str(rec.get("QT", "")).strip().upper()
    if qt not in ALL_QTYPES:
        return
    d = valid_domain_static(qh_raw)
    if not d or is_user_ignored(d, ignore_list):
        return
    touch_domain_locked(d, qtype=qt, source="querylog", ts=ts)


def read_new_querylog(tail_override=None, reset_metrics=False, blocking=False):
    global log_inode, log_offset, log_mtime, dirty
    if not log_lock.acquire(blocking=blocking):
        return
    try:
        if not os.path.exists(QUERYLOG_PATH):
            _set_log_active(False, f"файл не найден ({QUERYLOG_PATH})")
            return
        try:
            st = os.stat(QUERYLOG_PATH)
        except OSError as e:
            _set_log_active(False, str(e))
            return

        with lock:
            cur_ino = log_inode
            cur_off = log_offset
            log_mtime = int(st.st_mtime)

        force_tail = tail_override is not None
        first_run = (cur_ino is None)
        rotated = (not first_run and (st.st_ino != cur_ino or st.st_size < cur_off))

        if rotated and not force_tail:
            log_event("INFO", "log", f"Ротация querylog.json (было {cur_off} Б, стало {st.st_size} Б)")

        if not force_tail and not first_run and not rotated and st.st_size == cur_off:
            _set_log_active(True)
            return

        tail_bytes = tail_override if force_tail else INITIAL_TAIL_BYTES
        now_i = int(time.time())
        processed = 0
        new_off = cur_off
        batch = []
        try:
            with open(QUERYLOG_PATH, "rb") as f:
                if force_tail or first_run or (rotated and st.st_size > tail_bytes):
                    start = max(0, st.st_size - tail_bytes)
                    f.seek(start)
                    if start > 0:
                        f.readline()
                elif rotated:
                    f.seek(0)
                else:
                    f.seek(cur_off)
                new_off = f.tell()

                if reset_metrics:
                    with lock:
                        hourly.clear()
                        cid_stats.clear()
                        upstream_stats.clear()
                        slow_domains.clear()
                        elapsed_samples.clear()
                        stats["log_lines"] = 0
                        stats["filtered_skipped"] = 0

                while True:
                    raw_line = f.readline()
                    if not raw_line or not raw_line.endswith(b"\n"):
                        break
                    new_off = f.tell()
                    processed += 1
                    try:
                        batch.append(json.loads(raw_line.decode("utf-8", errors="ignore")))
                    except Exception:
                        continue
                    if len(batch) >= 200:
                        with lock:
                            cids_filter = parse_allowed_cids(settings.get("allowed_cids", ""))
                            for rec in batch:
                                ingest_record_locked(rec, now_i, cids_filter)
                        batch.clear()
        except OSError as e:
            _set_log_active(False, str(e))
            return

        if batch:
            with lock:
                cids_filter = parse_allowed_cids(settings.get("allowed_cids", ""))
                for rec in batch:
                    ingest_record_locked(rec, now_i, cids_filter)
            batch.clear()

        with lock:
            prune_analytics_locked(now_i)
            log_inode = st.st_ino
            log_offset = new_off
            stats["log_lines"] += processed
            if processed or reset_metrics or rotated or first_run:
                dirty = True
            if reset_metrics:
                save_all_locked(force=True)
            dom_cnt = len(db)
            q_cnt = len(quarantine)

        _set_log_active(True)
        if reset_metrics:
            log_event("INFO", "log", f"Перечитан хвост querylog.json: {processed} строк (база: {dom_cnt}, карантин: {q_cnt})")
        elif first_run and processed:
            log_event("INFO", "log", f"Первичный импорт querylog.json: {processed} строк (база: {dom_cnt}, карантин: {q_cnt})")
        elif processed:
            log_event("DEBUG", "log", f"Новые строки querylog.json: +{processed}")
    finally:
        log_lock.release()


def reread_log_async():
    with lock:
        if stats["rereading"]:
            return False
        stats["rereading"] = True
    log_event("INFO", "log", f"Запущено перечитывание хвоста querylog.json (до {REREAD_TAIL_BYTES // (1024 * 1024)} МБ)")

    def job():
        try:
            read_new_querylog(tail_override=REREAD_TAIL_BYTES, reset_metrics=True, blocking=True)
        except Exception as e:
            log_event("ERROR", "log", f"Сбой при перечитывании querylog.json: {e}")
        finally:
            with lock:
                stats["rereading"] = False

    threading.Thread(target=job, daemon=True).start()
    return True


def querylog_loop():
    while not stop_event.is_set():
        try:
            read_new_querylog(blocking=False)
        except Exception as e:
            log_event("ERROR", "sys", f"Ошибка в querylog_loop: {e}")
        stop_event.wait(LOG_POLL_INTERVAL)


def run_warmup(force_all=False):
    global dirty
    with lock:
        if stats["running"]:
            return
        if not force_all and stats["paused"]:
            return
        stats["running"] = True
        now = int(time.time())
        cur_settings = json.loads(json.dumps(settings))
        et = cur_settings["enabled_types"]
        prune_locked(now, need_slot=False)
        tasks = []
        for d, info in db.items():
            if info.get("paused"):
                continue
            if is_domain_sleeping(info, now, cur_settings):
                continue
            for qt, tstate in info.get("types", {}).items():
                if qt not in ALL_QTYPES or not et.get(qt, False):
                    continue
                if force_all or tstate.get("next_run", 0) <= now:
                    tasks.append((d, qt))
    try:
        if not tasks:
            return
        t0 = time.perf_counter()
        idx_lock = threading.Lock()
        idx = [0]
        res_map = {}

        def worker():
            while not stop_event.is_set():
                with idx_lock:
                    if idx[0] >= len(tasks):
                        return
                    d, qt = tasks[idx[0]]
                    idx[0] += 1
                ok, ms, ttl, note = dns_query(d, qt)
                log_event("DEBUG", "warmup", f"{d} ({qt}): ok={ok} {ms}мс ttl={ttl} [{note}]")
                qts = time.time()
                with idx_lock:
                    res_map[(d, qt)] = (ok, ms, ttl, note)
                    warmup_ts.append(qts)

        n_workers = min(WORKERS, max(1, len(tasks)))
        threads = [threading.Thread(target=worker, daemon=True) for _ in range(n_workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        done_ts = int(time.time())
        transitions = []
        ok_cnt = 0
        nx_cnt = 0
        nd_cnt = 0
        err_cnt = 0

        with lock:
            min_ref = settings["min_refresh"]
            max_ref = settings["max_refresh"]
            for (d, qt), (ok, ms, ttl, note) in res_map.items():
                info = db.get(d)
                if not info:
                    continue
                tstate = info["types"].get(qt)
                if tstate is None:
                    continue
                prev_ok = tstate.get("ok")
                prev_note = tstate.get("note", "")
                tstate["ok"] = ok
                tstate["ms"] = ms
                tstate["ttl"] = ttl
                tstate["note"] = note
                if ok:
                    tstate["ms_sum"] = tstate.get("ms_sum", 0) + ms
                    tstate["ms_count"] = tstate.get("ms_count", 0) + 1
                    if note == "NXDOMAIN":
                        nx_cnt += 1
                    elif note == "nodata":
                        nd_cnt += 1
                    else:
                        ok_cnt += 1
                    if ttl == 30 and note != "NXDOMAIN":
                        stats["opt30_total"] += 1
                        opt30_ts.append(done_ts)
                        hb = _get_hour_bucket_locked(done_ts)
                        hb["opt30"] += 1
                    wait_s = (ttl + 2) if ttl is not None else DEFAULT_REFRESH
                    wait_s = max(min_ref, min(max_ref, wait_s))
                    if prev_ok is False:
                        transitions.append(("INFO", "warmup", f"Восстановлен {d} ({qt}): {note} {ms} мс, TTL {ttl if ttl is not None else '—'} с"))
                    elif note == "NXDOMAIN" and prev_note != "NXDOMAIN" and prev_ok is not None:
                        transitions.append(("WARN", "warmup", f"{d} ({qt}) -> NXDOMAIN за {ms} мс (SOA TTL {ttl if ttl is not None else '—'} с)"))
                else:
                    err_cnt += 1
                    wait_s = FAIL_RETRY
                    if prev_ok is True or prev_ok is None or prev_note != note:
                        transitions.append(("WARN", "warmup", f"Сбой {d} ({qt}): {note} за {ms} мс (повтор через {wait_s} с)"))
                tstate["next_run"] = done_ts + wait_s
            dur = round(time.perf_counter() - t0, 2)
            stats["duration_s"] = dur
            stats["last_run"] = time.strftime("%Y-%m-%d %H:%M:%S")
            stats["last_batch"] = len(res_map)
            dirty = True
            if force_all:
                save_all_locked(force=True)

        for lvl, cat, msg in transitions:
            log_event(lvl, cat, msg)
        tag = "Ручной прогрев" if force_all else "Круг прогрева"
        sum_msg = f"{tag}: {len(res_map)} пар за {dur} с (OK: {ok_cnt}, nodata: {nd_cnt}, NXDOMAIN: {nx_cnt}, ошибок: {err_cnt})"
        if err_cnt > 0:
            log_event("WARN", "warmup", sum_msg)
        elif force_all:
            log_event("INFO", "warmup", sum_msg)
        else:
            log_event("DEBUG", "warmup", sum_msg)
    finally:
        with lock:
            stats["running"] = False


def scheduler_loop():
    while not stop_event.is_set():
        try:
            run_warmup(force_all=False)
        except Exception as e:
            log_event("ERROR", "sys", f"Ошибка в scheduler_loop: {e}")
        stop_event.wait(TICK_INTERVAL)


def flusher_loop():
    last_heartbeat = time.time() - HEARTBEAT_INTERVAL + 60
    while not stop_event.is_set():
        stop_event.wait(SAVE_INTERVAL)
        if stop_event.is_set():
            break
        try:
            summary_line = None
            with lock:
                now = int(time.time())
                prune_quarantine_locked(now)
                prune_analytics_locked(now)
                prune_locked(now, need_slot=False)
                save_all_locked(force=False)
                if time.time() - last_heartbeat >= HEARTBEAT_INTERVAL:
                    s = build_status_locked(compact=True)
                    hit_s = f"{s['cache_hit_pct']}%" if s["cache_hit_pct"] is not None else "—"
                    p95_s = f"{s['client_p95_ms']} мс" if s["client_p95_ms"] is not None else "—"
                    summary_line = (
                        f"Сводка: доменов {s['total']}/{s['max_domains']} "
                        f"(OK: {s['ok']}, ош.: {s['errors']}, спит: {s['sleeping']}, пауза: {s['paused_domains']}), "
                        f"Hit {hit_s} ({s['client_queries_24h']} запр./24ч), p95 {p95_s}, "
                        f"TTL30: {s['opt30_1h']}/ч, {s['warmup_rpm']} запр./мин, карантин: {s['quarantine']}"
                    )
                    last_heartbeat = time.time()
            if summary_line:
                log_event("INFO", "monitor", summary_line)
        except Exception as e:
            log_event("ERROR", "sys", f"Ошибка в flusher_loop: {e}")


def compute_metrics_locked(now):
    now_f = time.time()
    while warmup_ts and now_f - warmup_ts[0] > 60:
        warmup_ts.popleft()
    while opt30_ts and now - opt30_ts[0] > 3600:
        opt30_ts.popleft()
    warmup_rpm = len(warmup_ts)
    opt30_1h = len(opt30_ts)

    cur_h = (now // 3600) * 3600
    series = []
    tot_24 = 0
    hits_24 = 0
    misses_24 = 0
    filt_24 = 0
    ms_sum_24 = 0.0
    ms_cnt_24 = 0
    hms_sum_24 = 0.0
    hms_cnt_24 = 0
    mms_sum_24 = 0.0
    mms_cnt_24 = 0
    opt30_24 = 0

    for i in range(23, -1, -1):
        h_ts = cur_h - i * 3600
        b = hourly.get(str(h_ts)) or _new_hour_bucket()
        non_filt = b["hits"] + b["misses"]
        hit_pct = round((b["hits"] / non_filt) * 100, 1) if non_filt > 0 else None
        avg_ms = round(b["ms_sum"] / b["ms_cnt"], 1) if b["ms_cnt"] > 0 else None
        series.append({
            "h": h_ts,
            "tot": b["tot"],
            "non_filt": non_filt,
            "hits": b["hits"],
            "misses": b["misses"],
            "filt": b["filt"],
            "hit_pct": hit_pct,
            "avg_ms": avg_ms,
            "opt30": b["opt30"],
        })
        tot_24 += b["tot"]
        hits_24 += b["hits"]
        misses_24 += b["misses"]
        filt_24 += b["filt"]
        ms_sum_24 += b["ms_sum"]
        ms_cnt_24 += b["ms_cnt"]
        hms_sum_24 += b["hit_ms_sum"]
        hms_cnt_24 += b["hit_ms_cnt"]
        mms_sum_24 += b["miss_ms_sum"]
        mms_cnt_24 += b["miss_ms_cnt"]
        opt30_24 += b["opt30"]

    non_filt_24 = hits_24 + misses_24
    cache_hit_pct = round((hits_24 / non_filt_24) * 100, 1) if non_filt_24 > 0 else None
    client_avg_ms = round(ms_sum_24 / ms_cnt_24, 1) if ms_cnt_24 > 0 else None
    hit_avg_ms = round(hms_sum_24 / hms_cnt_24, 1) if hms_cnt_24 > 0 else None
    miss_avg_ms = round(mms_sum_24 / mms_cnt_24, 1) if mms_cnt_24 > 0 else None

    recent_ms = sorted(ms for ts, ms in elapsed_samples if ts >= now - 86400)
    if recent_ms:
        p95_idx = min(len(recent_ms) - 1, int(0.95 * (len(recent_ms) - 1)))
        client_p95_ms = round(recent_ms[p95_idx], 1)
    else:
        client_p95_ms = None

    return {
        "warmup_rpm": warmup_rpm,
        "opt30_1h": opt30_1h,
        "opt30_24h": opt30_24,
        "client_tot_24h": tot_24,
        "client_queries_24h": non_filt_24,
        "client_hits_24h": hits_24,
        "client_misses_24h": misses_24,
        "client_filt_24h": filt_24,
        "cache_hit_pct": cache_hit_pct,
        "client_avg_ms": client_avg_ms,
        "client_p95_ms": client_p95_ms,
        "hit_avg_ms": hit_avg_ms,
        "miss_avg_ms": miss_avg_ms,
        "hourly_24h": series,
    }


def build_status_locked(compact=False):
    now = int(time.time())
    cur_et = settings["enabled_types"]
    m = compute_metrics_locked(now)
    ev_sum = get_events_summary()
    log_age_s = max(0, now - log_mtime) if log_mtime > 0 else None

    items = []
    ok_domains = 0
    err_domains = 0
    sleeping_cnt = 0
    paused_dom_cnt = 0
    pairs_active = 0
    w_ms_sum = 0
    w_ms_cnt = 0

    for d, info in db.items():
        types = info.get("types", {})
        dom_paused = bool(info.get("paused", False))
        dom_sleeping = is_domain_sleeping(info, now, settings)
        if dom_paused:
            paused_dom_cnt += 1
        elif dom_sleeping:
            sleeping_cnt += 1

        ms_sum = 0
        ms_cnt = 0
        ttls = []
        active_states = []
        next_runs = []
        for qt, tstate in types.items():
            enabled = bool(cur_et.get(qt, False))
            if enabled:
                pairs_active += 1
                active_states.append(tstate.get("ok"))
                if tstate.get("next_run", 0) > 0:
                    next_runs.append(tstate["next_run"])
            ms_sum += tstate.get("ms_sum", 0)
            ms_cnt += tstate.get("ms_count", 0)
            if isinstance(tstate.get("ttl"), int) and enabled:
                ttls.append(tstate["ttl"])
        w_ms_sum += ms_sum
        w_ms_cnt += ms_cnt

        if active_states and all(s is True for s in active_states):
            dom_ok = True
            ok_domains += 1
        elif any(s is False for s in active_states):
            dom_ok = False
            err_domains += 1
        else:
            dom_ok = None

        if not compact:
            avg_ms = round(ms_sum / ms_cnt) if ms_cnt > 0 else None
            min_ttl = min(ttls) if ttls else None
            next_due = min(next_runs) if next_runs else 0
            items.append({
                "domain": d,
                "added": info.get("added", 0),
                "last_seen": info.get("last_seen", 0),
                "hits": info.get("hits", 0),
                "pinned": bool(info.get("pinned", False)),
                "hide_top": bool(info.get("hide_top", False)),
                "paused": dom_paused,
                "sleeping": dom_sleeping,
                "source": info.get("source", "querylog"),
                "types": types,
                "ok": dom_ok,
                "avg_ms": avg_ms,
                "ms_sum": ms_sum,
                "ms_count": ms_cnt,
                "min_ttl": min_ttl,
                "next_due": next_due,
            })

    warmup_avg_ms = round(w_ms_sum / w_ms_cnt, 1) if w_ms_cnt > 0 else None

    if compact:
        return {
            "status": "paused" if stats["paused"] else ("ok" if stats["log_active"] else "log_missing"),
            "paused": stats["paused"],
            "running": stats["running"],
            "capture_enabled": settings["capture_enabled"],
            "eco_mode": settings["eco_mode"],
            "log_active": stats["log_active"],
            "log_age_s": log_age_s,
            "ok": ok_domains,
            "total": len(db),
            "max_domains": settings["max_domains"],
            "pairs_active": pairs_active,
            "sleeping": sleeping_cnt,
            "paused_domains": paused_dom_cnt,
            "errors": err_domains,
            "quarantine": len(quarantine),
            "ignored": len(ignore_list),
            "warmup_avg_ms": warmup_avg_ms,
            "warmup_rpm": m["warmup_rpm"],
            "opt30_1h": m["opt30_1h"],
            "opt30_24h": m["opt30_24h"],
            "cache_hit_pct": m["cache_hit_pct"],
            "client_queries_24h": m["client_queries_24h"],
            "client_avg_ms": m["client_avg_ms"],
            "client_p95_ms": m["client_p95_ms"],
            "log_level": current_log_level,
            "log_warn_count": ev_sum["warn_count"],
            "log_err_count": ev_sum["err_count"],
            "last_error": ev_sum["last_error"],
            "last_warn": ev_sum["last_warn"],
        }

    q_items = sorted(quarantine.items(), key=lambda kv: (-kv[1]["hits"], -kv[1]["last_seen"]))[:200]
    quarantine_items = [
        {
            "domain": d,
            "hits": q["hits"],
            "first_seen": q["first_seen"],
            "last_seen": q["last_seen"],
            "types": sorted(q["types"]),
        }
        for d, q in q_items
    ]

    z_cnt = Counter(root_zone(d) for d in db)
    zones = [{"zone": z, "count": c} for z, c in z_cnt.most_common(20)]

    clients = []
    for cid, cs in sorted(cid_stats.items(), key=lambda kv: -kv[1]["tot"])[:20]:
        nf = cs["hits"] + cs["misses"]
        clients.append({
            "cid": cid,
            "tot": cs["tot"],
            "hits": cs["hits"],
            "misses": cs["misses"],
            "hit_pct": round((cs["hits"] / nf) * 100, 1) if nf > 0 else None,
            "avg_ms": round(cs["ms_sum"] / cs["ms_cnt"], 1) if cs["ms_cnt"] > 0 else None,
        })

    upstreams = []
    for u, us in sorted(upstream_stats.items(), key=lambda kv: -kv[1]["cnt"])[:15]:
        upstreams.append({
            "upstream": u,
            "cnt": us["cnt"],
            "avg_ms": round(us["ms_sum"] / us["ms_cnt"], 1) if us["ms_cnt"] > 0 else None,
        })

    slows = []
    for d, sd in slow_domains.items():
        if sd["cnt"] < 1:
            continue
        slows.append({
            "domain": d,
            "cnt": sd["cnt"],
            "avg_ms": round(sd["ms_sum"] / sd["cnt"], 1),
            "max_ms": round(sd["ms_max"], 1),
            "last_seen": sd["last_seen"],
        })
    slows.sort(key=lambda x: (-x["avg_ms"], -x["cnt"]))
    slows = slows[:15]

    return {
        **stats,
        **m,
        "total_count": len(items),
        "ok_count": ok_domains,
        "err_count": err_domains,
        "sleeping_count": sleeping_cnt,
        "paused_dom_count": paused_dom_cnt,
        "pairs_active": pairs_active,
        "warmup_avg_ms": warmup_avg_ms,
        "quarantine_count": len(quarantine),
        "ignore_count": len(ignore_list),
        "ignore_list": list(ignore_list),
        "settings": json.loads(json.dumps(settings)),
        "log_age_s": log_age_s,
        "log_level": current_log_level,
        "log_file": LOG_FILE,
        "log_warn_count": ev_sum["warn_count"],
        "log_err_count": ev_sum["err_count"],
        "tick_interval": TICK_INTERVAL,
        "now": now,
        "items": items,
        "quarantine_items": quarantine_items,
        "zones": zones,
        "clients": clients,
        "upstreams": upstreams,
        "slow_domains": slows,
    }


HTML = r"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DNS Warmup (AGH VPS)</title>
<style>
  :root { --bg:#0f172a; --card:#1e293b; --card2:#162032; --text:#e2e8f0; --muted:#94a3b8; --acc:#38bdf8; --ok:#22c55e; --err:#ef4444; --warn:#f59e0b; --bdr:#334155; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); padding:18px; }
  .wrap { max-width:1240px; margin:0 auto; }
  .top { display:flex; align-items:flex-start; justify-content:space-between; flex-wrap:wrap; gap:10px; margin-bottom:12px; }
  h1 { font-size:21px; margin:0; display:flex; align-items:center; gap:9px; }
  .dot { width:10px; height:10px; border-radius:50%; background:var(--ok); display:inline-block; flex-shrink:0; }
  .dot.paused { background:var(--warn); }
  .dot.err { background:var(--err); }
  .sub { font-size:12px; color:var(--muted); margin-top:4px; }
  .btns { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
  button { background:var(--acc); color:#0f172a; border:none; padding:8px 14px; border-radius:8px; font-weight:600; cursor:pointer; font-size:13px; }
  button.sec { background:var(--card); color:var(--text); border:1px solid var(--bdr); }
  button.sec:hover { border-color:var(--acc); }
  button.sec.paused { border-color:var(--warn); color:var(--warn); }
  button.danger { background:rgba(239,68,68,.15); color:var(--err); border:1px solid rgba(239,68,68,.45); }
  button:disabled { opacity:.5; cursor:not-allowed; }
  button.icon { background:transparent; color:var(--muted); padding:2px 6px; border:1px solid var(--bdr); font-size:13px; display:inline-flex; align-items:center; justify-content:center; vertical-align:middle; border-radius:6px; min-width:26px; height:24px; }
  button.icon:hover { color:var(--text); border-color:var(--acc); }
  button.icon.active { color:var(--warn); border-color:var(--warn); }
  button.icon.ban { color:#fb923c; }
  button.icon.del { color:var(--err); }
  button.icon.go { color:var(--ok); }
  button.sm { padding:4px 9px; font-size:12px; border-radius:6px; }
  .tiphint { border-bottom:1px dotted rgba(148,163,184,.55); cursor:help; }

  .toggles { display:flex; gap:7px; flex-wrap:wrap; align-items:center; background:var(--card); border:1px solid var(--bdr); border-radius:10px; padding:8px 12px; margin-bottom:14px; }
  .tgl-lbl { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.03em; margin-right:2px; }
  .tgl-sep { width:1px; height:20px; background:var(--bdr); margin:0 4px; }
  button.pillbtn { background:#0f172a; color:var(--muted); border:1px solid var(--bdr); padding:5px 10px; border-radius:99px; font-size:12px; font-weight:600; cursor:pointer; display:inline-flex; align-items:center; gap:5px; }
  button.pillbtn.on { color:var(--ok); border-color:rgba(34,197,94,.5); background:rgba(34,197,94,.1); }
  button.pillbtn.warnon { color:var(--warn); border-color:rgba(245,158,11,.55); background:rgba(245,158,11,.1); }
  button.pillbtn.off { color:var(--muted); opacity:.85; }
  button.pillbtn:hover { border-color:var(--acc); color:var(--text); }
  .pdot { width:6px; height:6px; border-radius:50%; background:currentColor; display:inline-block; }

  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:10px; margin-bottom:14px; }
  .card { background:var(--card); padding:11px 13px; border-radius:12px; border:1px solid var(--bdr); }
  .lbl { font-size:10.5px; color:var(--muted); margin-bottom:5px; text-transform:uppercase; letter-spacing:.03em; display:inline-block; }
  .val { font-size:18px; font-weight:700; font-variant-numeric:tabular-nums; }
  .mini { font-size:11px; color:var(--muted); margin-top:3px; font-variant-numeric:tabular-nums; line-height:1.35; }

  .chartcard { background:var(--card); border:1px solid var(--bdr); border-radius:12px; padding:12px 16px; margin-bottom:14px; }
  .charthead { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:6px; }
  .charthead h2 { font-size:14px; margin:0; }
  .legend { display:flex; gap:12px; font-size:11px; color:var(--muted); align-items:center; flex-wrap:wrap; }
  .lg-sw { display:inline-block; width:10px; height:10px; border-radius:2px; margin-right:4px; vertical-align:-1px; }
  .svgwrap { width:100%; overflow:hidden; }
  svg.chart { width:100%; height:175px; display:block; }

  .tabs { display:flex; gap:6px; flex-wrap:wrap; margin-bottom:12px; border-bottom:1px solid var(--bdr); padding-bottom:8px; }
  button.tab { background:transparent; color:var(--muted); border:1px solid transparent; padding:7px 14px; border-radius:8px; font-size:13px; font-weight:600; cursor:pointer; }
  button.tab:hover { color:var(--text); background:rgba(51,65,85,.4); }
  button.tab.active { background:var(--card); color:var(--acc); border-color:var(--bdr); }

  .topcard { background:var(--card); border:1px solid var(--bdr); border-radius:12px; padding:14px 16px; margin-bottom:14px; }
  .tophead { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; }
  .tophead h2 { font-size:15px; margin:0; }
  .topmeta { font-size:12px; color:var(--muted); font-variant-numeric:tabular-nums; }
  .tcols, .trow { display:grid; grid-template-columns:minmax(180px,1.4fr) minmax(190px,1.1fr) 82px; gap:12px; align-items:center; }
  .tcols { font-size:11px; text-transform:uppercase; color:var(--muted); font-weight:600; padding-bottom:7px; border-bottom:1px solid var(--bdr); letter-spacing:.03em; }
  .trow { padding:8px 0; border-bottom:1px solid rgba(51,65,85,.55); font-size:13.5px; }
  .trow:last-child { border-bottom:none; }
  .trow.dim { opacity:.75; }
  .tdom { display:flex; align-items:center; gap:7px; min-width:0; }
  .tname { overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  button.ticon-btn { background:transparent; border:none; padding:2px; border-radius:4px; color:var(--muted); display:inline-flex; align-items:center; justify-content:center; flex-shrink:0; cursor:pointer; }
  button.ticon-btn:hover { color:var(--text); }
  button.ticon-btn.off { color:var(--warn); }
  .pindot { width:6px; height:6px; border-radius:50%; background:var(--warn); display:inline-block; flex-shrink:0; }
  .treq { display:flex; align-items:center; gap:10px; justify-content:flex-end; }
  .tnum { font-variant-numeric:tabular-nums; white-space:nowrap; font-size:13px; }
  .barwrap { width:100px; height:5px; background:#334155; border-radius:99px; overflow:hidden; flex-shrink:0; }
  .barfill { height:100%; background:#cbd5e1; border-radius:99px; }
  .barfill.ok { background:var(--ok); }
  .tms { text-align:right; font-variant-numeric:tabular-nums; font-size:13px; white-space:nowrap; }
  .topfoot { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; }
  button.morelink { background:transparent; color:#4ade80; border:none; padding:8px 0 0; font-size:12.5px; font-weight:600; cursor:pointer; }
  button.morelink.hidlink { color:var(--muted); }
  button.morelink.hidlink.active { color:var(--warn); }
  button.morelink:hover { text-decoration:underline; }
  .empty { color:var(--muted); font-size:13px; padding:12px 0 4px; }

  .bar { display:flex; gap:8px; margin-bottom:10px; flex-wrap:wrap; align-items:center; }
  input, select { background:var(--card); color:var(--text); border:1px solid var(--bdr); padding:8px 11px; border-radius:8px; font-size:13px; }
  input.grow { flex:1; min-width:200px; }
  label.chk { display:inline-flex; align-items:center; gap:6px; font-size:12.5px; color:var(--muted); cursor:pointer; user-select:none; padding:0 4px; }
  .msg { font-size:12.5px; color:var(--err); min-height:16px; margin-bottom:6px; }
  .msg.ok { color:var(--ok); }
  .tbox { overflow-x:auto; background:var(--card); border-radius:12px; border:1px solid var(--bdr); }
  table { width:100%; border-collapse:collapse; }
  th, td { padding:8px 11px; text-align:left; border-bottom:1px solid var(--bdr); font-size:13px; white-space:nowrap; font-variant-numeric:tabular-nums; }
  th { color:var(--muted); font-weight:600; font-size:10.5px; text-transform:uppercase; }
  tr:last-child td { border-bottom:none; }
  tr.hidrow td:first-child, tr.dimrow td:first-child { color:var(--muted); }
  .actions { display:inline-flex; gap:4px; align-items:center; }
  .tpills { display:inline-flex; gap:4px; flex-wrap:nowrap; }
  .tpill { font-size:11px; padding:2px 6px; border-radius:6px; background:#0f172a; border:1px solid var(--bdr); color:var(--muted); }
  .tpill.ok { color:var(--ok); border-color:rgba(34,197,94,.4); }
  .tpill.err { color:var(--err); border-color:rgba(239,68,68,.5); }
  .tpill.warnpill { color:var(--warn); border-color:rgba(245,158,11,.5); }
  .tpill.dis { opacity:.45; text-decoration:line-through; }
  .badge { font-size:10px; padding:1.5px 5.5px; border-radius:5px; background:#0f172a; color:var(--muted); margin-left:5px; border:1px solid var(--bdr); }
  .badge.querylog { color:var(--acc); }
  .badge.manual { color:var(--warn); }
  .badge.hid { color:var(--warn); border-color:rgba(245,158,11,.45); }
  .badge.sleep { color:#a78bfa; border-color:rgba(167,139,250,.45); }
  .badge.pau { color:#fb923c; border-color:rgba(251,146,60,.5); }
  .badge.errb { color:#ef4444; border-color:rgba(239,68,68,.6); background:rgba(239,68,68,.14); font-weight:700; }
  .badge.warnb { color:#f59e0b; border-color:rgba(245,158,11,.6); background:rgba(245,158,11,.14); font-weight:700; }
  .ok { color:var(--ok); font-weight:600; }
  .warn { color:var(--warn); font-weight:600; }
  .err { color:var(--err); font-weight:600; }
  .muted { color:var(--muted); }
  .hidden { display:none !important; }

  .logtbl td { white-space:normal; word-break:break-word; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; vertical-align:top; padding:7px 10px; }
  .logtbl td.nowrap { white-space:nowrap; }
  .lb { display:inline-block; font-size:10.5px; font-weight:700; padding:1.5px 6px; border-radius:5px; border:1px solid var(--bdr); min-width:50px; text-align:center; }
  .lb.DEBUG { color:#94a3b8; border-color:#475569; }
  .lb.INFO { color:#38bdf8; border-color:rgba(56,189,248,.45); background:rgba(56,189,248,.08); }
  .lb.WARN { color:#f59e0b; border-color:rgba(245,158,11,.5); background:rgba(245,158,11,.1); }
  .lb.ERROR { color:#ef4444; border-color:rgba(239,68,68,.55); background:rgba(239,68,68,.12); }
  .cattag { color:#cbd5e1; background:#0f172a; border:1px solid var(--bdr); border-radius:5px; padding:1.5px 6px; font-size:11px; }

  .agrid { display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:12px; }
  .acard { background:var(--card); border:1px solid var(--bdr); border-radius:12px; padding:14px; overflow-x:auto; }
  .acard h3 { font-size:14px; margin:0 0 10px; color:var(--text); }
  .igchips { display:flex; gap:8px; flex-wrap:wrap; margin-top:10px; }
  .igchip { background:#0f172a; border:1px solid var(--bdr); border-radius:8px; padding:6px 10px; font-size:13px; display:inline-flex; align-items:center; gap:8px; }

  .modal-bg { position:fixed; inset:0; background:rgba(2,6,23,.76); display:flex; align-items:center; justify-content:center; padding:16px; z-index:900; }
  .modal { background:var(--card); border:1px solid var(--bdr); border-radius:14px; max-width:600px; width:100%; max-height:92vh; overflow-y:auto; padding:20px; }
  .mhead { display:flex; align-items:center; justify-content:space-between; margin-bottom:14px; }
  .mhead h2 { margin:0; font-size:18px; }
  .fgrid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; margin-bottom:14px; }
  .fg label { display:block; font-size:11.5px; color:var(--muted); margin-bottom:4px; }
  .fg input, .fg select { width:100%; }
  .msect { border-top:1px solid var(--bdr); padding-top:12px; margin-top:12px; }
  .msect h3 { font-size:13px; margin:0 0 8px; color:var(--muted); text-transform:uppercase; letter-spacing:.03em; }
  .mfoot { display:flex; justify-content:flex-end; gap:8px; margin-top:14px; }
  code.inline { background:#0f172a; padding:2px 6px; border-radius:5px; font-size:12px; color:var(--acc); border:1px solid var(--bdr); }

  #tooltip { position:fixed; z-index:2000; pointer-events:none; max-width:300px; background:#020617; color:#f1f5f9; border:1px solid #475569; border-radius:8px; padding:7px 10px; font-size:12px; line-height:1.4; white-space:pre-line; box-shadow:0 8px 24px rgba(0,0,0,.55); opacity:0; transition:opacity .12s ease; }
  #tooltip.show { opacity:1; }

  @media (max-width: 680px) {
    .tcols, .trow { grid-template-columns:1fr auto 60px; gap:8px; }
    .barwrap { display:none; }
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <h1><span class="dot" id="liveDot"></span>DNS Warmup (AGH VPS)</h1>
      <div class="sub" id="cfg">Загрузка...</div>
    </div>
    <div class="btns">
      <button class="sec" onclick="openSettings()" data-tip="Открыть настройки лимитов, интервалов, эко-режима, ClientID, уровня журнала и инструментов обслуживания.">Настройки</button>
      <button id="btnPause" class="sec" onclick="togglePause()" data-tip="Настоящая серверная пауза: временно останавливает автоматический прогрев всех доменов (кнопка «Прогреть все» продолжает работать).">Пауза</button>
      <button id="btnRun" onclick="triggerRun()" data-tip="Немедленно отправить внеочередной круг прогрева для всех активных доменов (кроме поставленных на паузу и спящих в эко-режиме).">Прогреть все</button>
    </div>
  </div>

  <div class="toggles">
    <span class="tgl-lbl tiphint" data-tip="Быстрые переключатели без перезапуска сервиса. Изменения сразу сохраняются в state.json.">Тумблеры:</span>
    <button id="tglCap" class="pillbtn on" onclick="toggleCapture()" data-tip="Автозахват новых доменов из querylog.json. Если выключить — список замораживается (новые сайты не добавляются и старые не вытесняются), но метрики кэша и время последнего открытия продолжают обновляться."><span class="pdot"></span><span id="tglCapTxt">Автозахват</span></button>
    <div class="tgl-sep"></div>
    <span class="tgl-lbl tiphint" data-tip="Какие типы DNS-записей захватывать из лога и поддерживать в кэше AdGuard Home.">Типы:</span>
    <button id="tglA" class="pillbtn on" onclick="toggleType('A')" data-tip="IPv4-записи (A). Основной тип запросов — отключать не рекомендуется."><span class="pdot"></span>A</button>
    <button id="tglHTTPS" class="pillbtn on" onclick="toggleType('HTTPS')" data-tip="Записи типа HTTPS (SVCB/65). Часто запрашиваются современными браузерами; при отключении снижается число пар и пропадают ответы nodata (∅)."><span class="pdot"></span>HTTPS</button>
    <button id="tglAAAA" class="pillbtn off" onclick="toggleType('AAAA')" data-tip="IPv6-записи (AAAA). Пока в AdGuard Home включено aaaa_disabled: true, держать выключенным — включай только если активируешь IPv6 на сервере."><span class="pdot"></span>AAAA</button>
    <div class="tgl-sep"></div>
    <button id="tglEco" class="pillbtn off" onclick="toggleEco()" data-tip="Эко-режим: не тратит запросы на незакреплённые домены, которые никто не открывал дольше указанного числа часов (меняется в Настройках). Как только клиент снова обратится к сайту, он мгновенно просыпается."><span class="pdot"></span><span id="tglEcoTxt">Эко-режим</span></button>
    <div class="tgl-sep"></div>
    <button id="btnReread" class="pillbtn" onclick="rereadLog()" data-tip="Перечитывает хвост querylog.json (до 16 МБ) в фоне: сразу заполняет 24-часовой график, Cache Hit %, аналитику и добирает домены после увеличения лимита. Накопленные счётчики открытий не дублируются.">↻ Перечитать лог</button>
  </div>

  <div class="grid">
    <div class="card"><div class="lbl tiphint" data-tip="Состояние фонового планировщика прогрева и текущий темп отправки запросов на локальный AdGuard Home (127.0.0.1:53).">Статус прогрева</div><div class="val" id="st">—</div><div class="mini" id="stSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Чтение /opt/AdGuardHome/data/querylog.json. Возраст показывает, когда AGH последний раз сбрасывал буфер на диск (обычно раз в несколько минут или по заполнению size_memory).">Query Log AGH</div><div class="val" id="sn">—</div><div class="mini" id="snSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Количество доменов, у которых все включённые типы записей ответили без ошибок (NXDOMAIN и NODATA считаются валидными ответами).">Прогрето / Всего</div><div class="val" id="ok">—</div><div class="mini" id="okSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Реальная доля попаданий в кэш AdGuard Home за последние 24 часа для зашифрованных клиентов (DoH/DoT/DoQ), без 127.0.0.1 и заблокированной рекламы.">Cache Hit % (24ч)</div><div class="val" id="chit">—</div><div class="mini" id="chitSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Реальная задержка обработки запросов клиентов (поле Elapsed из querylog.json) за 24ч: среднее, p95 (95% запросов быстрее этого значения), а также отдельно кэш (hit) и апстрим (miss).">Задержка клиентов</div><div class="val" id="clat">—</div><div class="mini" id="clatSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Сколько раз прогревщик получал ответ с TTL ровно 30 с. При cache_optimistic_answer_ttl: 30s это часто совпадает с optimistic cache, но такой TTL может приходить и от обычных коротких записей.">Ответы с TTL 30 с</div><div class="val" id="opt30">—</div><div class="mini" id="opt30Sub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Вытесненные домены (LRU/давность), блокировки AGH за весь прочитанный хвост/сессию (за 24 ч смотри в Cache Hit %) и размер игнор-листа.">Вытеснено / Фильтр</div><div class="val" id="ev">—</div><div class="mini" id="evSub">—</div></div>
    <div class="card"><div class="lbl tiphint" data-tip="Время последнего фактического обновления хотя бы одной записи, число прочитанных за эту сессию строк лога и средний отклик локального 127.0.0.1:53.">Последний запуск</div><div class="val" style="font-size:13px" id="lr">—</div><div class="mini" id="lrSub">—</div></div>
  </div>

  <div class="chartcard">
    <div class="charthead">
      <h2 class="tiphint" data-tip="Почасовая история реальных клиентских запросов (без 127.0.0.1) за последние 24 часа. Наведи курсор на любой столбец, чтобы увидеть точные цифры.">Активность и попадания в кэш (24 ч)</h2>
      <div class="legend">
        <span><span class="lg-sw" style="background:rgba(56,189,248,.45)"></span>Запросы клиентов</span>
        <span><span class="lg-sw" style="background:#22c55e;border-radius:99px"></span>Cache Hit %</span>
        <button class="sec sm" onclick="toggleChart()" id="chartToggleBtn" data-tip="Свернуть или развернуть блок графика.">Свернуть</button>
      </div>
    </div>
    <div id="chartBox">
      <div class="svgwrap" id="chartWrap"></div>
    </div>
  </div>

  <div class="tabs">
    <button class="tab active" id="tabDomains" onclick="showTab('domains')" data-tip="Основной список доменов, которые прогревает служба, и карточка лидеров по открытиям.">Домены <span class="muted" id="tcDomains"></span></button>
    <button class="tab" id="tabQuarantine" onclick="showTab('quarantine')" data-tip="Кандидаты, которые ещё не набрали порог открытий (MIN_HITS). Можно заранее отправить любой домен в прогрев или кинуть мусор в игнор.">Карантин <span class="muted" id="tcQuar"></span></button>
    <button class="tab" id="tabIgnore" onclick="showTab('ignore')" data-tip="Пользовательский чёрный список доменов (хранится в state.json). Поддерживает точные домены, поддомены и части слов без точки.">Игнор-лист <span class="muted" id="tcIgn"></span></button>
    <button class="tab" id="tabAnalytics" onclick="showTab('analytics')" data-tip="Статистика, которой нет в стандартном интерфейсе AdGuard Home: зоны в базе, Cache Hit % по клиентам, победы апстримов и самые медленные домены на miss.">Аналитика</button>
    <button class="tab" id="tabLogs" onclick="showTab('logs')" data-tip="Журнал событий, сбоев, восстановлений, ротации querylog.json и периодических сводок мониторинга. Дублируется в /opt/dns-warmup/events.log и journalctl.">Журнал <span id="tcLogs"></span></button>
  </div>

  <!-- TAB: DOMAINS -->
  <div id="paneDomains">
    <div class="topcard">
      <div class="tophead">
        <h2>Часто запрашиваемые домены</h2>
        <div class="topmeta" id="topMeta">—</div>
      </div>
      <div class="tcols">
        <div>Домен</div>
        <div style="text-align:right">Открытий</div>
        <div style="text-align:right">Ср. мс</div>
      </div>
      <div id="topBody"></div>
      <div class="topfoot">
        <button id="topBtn" class="morelink" onclick="toggleTop()" style="display:none">Показать больше</button>
        <button id="hidBtn" class="morelink hidlink" onclick="toggleShowHidden()" style="display:none"></button>
      </div>
    </div>

    <div class="bar">
      <input class="grow" id="newDomain" placeholder="Добавить домен вручную (закрепится со звёздочкой ★)" onkeydown="if(event.key==='Enter')addDomain()">
      <button onclick="addDomain()" data-tip="Добавит домен вручную с текущими активными типами записей и сразу закрепит от вытеснения и эко-режима.">Добавить</button>
      <input id="searchBox" placeholder="Поиск по списку..." oninput="render()">
      <select id="sortBy" onchange="render()">
        <option value="hits">По открытиям</option>
        <option value="errors">Ошибки / Ожидание</option>
        <option value="ttl">По мин. TTL</option>
        <option value="next">По ближайшему тику</option>
        <option value="name">По имени (не прыгают)</option>
        <option value="avg">По среднему мс</option>
        <option value="recent">Недавно открытые</option>
      </select>
      <label class="chk" data-tip="Показать только домены с ошибками или в ожидании первого ответа."><input type="checkbox" id="onlyErr" onchange="render()"> Только ошибки</label>
    </div>
    <div class="msg" id="msg"></div>
    <div class="tbox">
      <table>
        <thead><tr>
          <th>Домен</th>
          <th class="tiphint" data-tip="Последний ответ, TTL и статус (NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT). ∅ означает пустой ответ NODATA (не ошибка). Перечёркнутые плашки отключены тумблером сверху.">Типы записей</th>
          <th class="tiphint" data-tip="Среднее время ответа локального 127.0.0.1:53 по всем замерам прогревщика.">Среднее</th>
          <th class="tiphint" data-tip="Минимальный TTL среди включённых типов записей этого домена.">Мин. TTL</th>
          <th class="tiphint" data-tip="Обратный отсчёт до следующей проверки планировщиком (с учётом паузы и эко-режима).">След. тик</th>
          <th>Открытий</th>
          <th>Был открыт</th>
          <th style="text-align:right">Действия</th>
        </tr></thead>
        <tbody id="tb"></tbody>
      </table>
    </div>
  </div>

  <!-- TAB: QUARANTINE -->
  <div id="paneQuarantine" class="hidden">
    <div class="bar">
      <input class="grow" id="qSearch" placeholder="Поиск в карантине..." oninput="renderQuarantine()">
      <span class="muted" style="font-size:12.5px" id="qMeta">Показано до 200 самых активных кандидатов</span>
    </div>
    <div class="tbox">
      <table>
        <thead><tr><th>Домен</th><th>Открытий / Порог</th><th>Замеченные типы</th><th>Был открыт</th><th style="text-align:right">Действия</th></tr></thead>
        <tbody id="qb"></tbody>
      </table>
    </div>
  </div>

  <!-- TAB: IGNORE -->
  <div id="paneIgnore" class="hidden">
    <div class="bar">
      <input class="grow" id="igInput" placeholder="Домен или шаблон (напр. telemetry.site.ru или yabs)" onkeydown="if(event.key==='Enter')addIgnoreManual()">
      <button onclick="addIgnoreManual()" data-tip="Если указать с точкой (sub.site.ru) — блокирует сам домен и все поддомены. Без точки (word) — отсекает любые домены, содержащие эту подстроку.">В игнор-лист</button>
    </div>
    <div class="msg" id="igMsg"></div>
    <div class="topcard">
      <div class="tophead">
        <h2>Заблокированные для прогрева домены</h2>
        <div class="topmeta">Сразу вырезаются из базы и карантина (не влияет на доступ в интернет)</div>
      </div>
      <div id="igBody"></div>
    </div>
  </div>

  <!-- TAB: ANALYTICS -->
  <div id="paneAnalytics" class="hidden">
    <div class="agrid">
      <div class="acard">
        <h3 class="tiphint" data-tip="Какие корневые зоны занимают больше всего слотов внутри текущего лимита базы прогрева.">Корневые зоны в базе (топ-20)</h3>
        <table><thead><tr><th>Зона</th><th style="text-align:right">Доменов</th></tr></thead><tbody id="abZones"></tbody></table>
      </div>
      <div class="acard">
        <h3 class="tiphint" data-tip="Разбивка запросов по Client ID (DoH-пути) или IP с реальным % попаданий в кэш и средней задержкой за период чтения лога.">Клиенты (CID) и кэш</h3>
        <table><thead><tr><th>Клиент</th><th style="text-align:right">Запр.</th><th style="text-align:right">Hit %</th><th style="text-align:right">Ср. мс</th></tr></thead><tbody id="abClients"></tbody></table>
      </div>
      <div class="acard">
        <h3 class="tiphint" data-tip="Какой внешний DNS-апстрим AdGuard Home чаще всего выигрывал ответ на промахах кэша и с какой средней задержкой.">Апстримы AGH (miss)</h3>
        <table><thead><tr><th>Апстрим</th><th style="text-align:right">Ответов</th><th style="text-align:right">Ср. мс</th></tr></thead><tbody id="abUp"></tbody></table>
      </div>
      <div class="acard">
        <h3 class="tiphint" data-tip="Домены, которые медленнее всего отвечали при промахах кэша (реальные запросы к внешним апстримам).">Самые медленные домены (miss)</h3>
        <table><thead><tr><th>Домен</th><th style="text-align:right">Miss</th><th style="text-align:right">Ср. мс</th><th style="text-align:right">Макс</th></tr></thead><tbody id="abSlow"></tbody></table>
      </div>
    </div>
  </div>

  <!-- TAB: LOGS -->
  <div id="paneLogs" class="hidden">
    <div class="bar">
      <select id="logLvlFilter" onchange="loadLogs()" data-tip="Фильтр отображаемых событий по важности.">
        <option value="ALL">Все уровни</option>
        <option value="INFO">INFO и выше</option>
        <option value="WARN">WARN + ERROR</option>
        <option value="ERROR">Только ERROR</option>
        <option value="DEBUG">Только DEBUG</option>
      </select>
      <select id="logCatFilter" onchange="loadLogs()" data-tip="Фильтр по подсистеме службы.">
        <option value="ALL">Все категории</option>
        <option value="monitor">monitor (сводки)</option>
        <option value="warmup">warmup (прогрев)</option>
        <option value="log">log (querylog.json)</option>
        <option value="domain">domain (база)</option>
        <option value="cfg">cfg (настройки)</option>
        <option value="api">api (запросы)</option>
        <option value="sys">sys (служба)</option>
      </select>
      <input class="grow" id="logSearch" placeholder="Поиск по журналу..." oninput="scheduleLoadLogs()">
      <button id="btnLogDebug" class="pillbtn off" onclick="toggleDebugLog()" data-tip="Включает запись подробных DEBUG-событий (каждый DNS-запрос прогрева и TCP fallback). После диагностики лучше выключить."><span class="pdot"></span>DEBUG: ВЫКЛ</button>
      <button id="btnLogPause" class="sec sm" onclick="toggleLogsPause()" data-tip="Приостанавливает автообновление списка, чтобы удобно выделить и скопировать строку.">Пауза ленты</button>
      <button class="sec sm" onclick="loadLogs()" data-tip="Обновить журнал вручную.">↻</button>
      <button class="sec sm" onclick="downloadLogs()" data-tip="Скачать полный файл events.log (включая архивы ротации .1/.2).">Скачать .log</button>
      <button class="danger sm" onclick="clearLogs()" data-tip="Очистить буфер в памяти и удалить файлы events.log на диске.">Очистить</button>
    </div>
    <div class="sub" id="logMeta" style="margin-bottom:8px">—</div>
    <div class="tbox">
      <table class="logtbl">
        <thead><tr>
          <th style="width:155px">Время</th>
          <th style="width:78px">Уровень</th>
          <th style="width:96px">Категория</th>
          <th>Сообщение</th>
        </tr></thead>
        <tbody id="lb"></tbody>
      </table>
    </div>
  </div>
</div>

<!-- SETTINGS MODAL -->
<div class="modal-bg hidden" id="setModal" onclick="if(event.target===this)closeSettings()">
  <div class="modal">
    <div class="mhead">
      <h2>Настройки и обслуживание</h2>
      <button class="icon" onclick="closeSettings()" title="Закрыть">✕</button>
    </div>
    <div class="fgrid">
      <div class="fg"><label class="tiphint" data-tip="Максимум незакреплённых и закреплённых доменов в базе прогрева (10–2000). Для VPS с 95 МБ кэша комфортно 300–500.">Лимит доменов (MAX_DOMAINS)</label><input type="number" id="sMaxDom" min="10" max="2000"></div>
      <div class="fg"><label class="tiphint" data-tip="Сколько отдельных открытий (с учётом 2-секундной склейки) должен набрать домен в карантине до попадания в базу.">Порог карантина (MIN_HITS)</label><input type="number" id="sMinHits" min="1" max="100"></div>
      <div class="fg"><label class="tiphint" data-tip="Минимальная пауза между обновлениями одной пары (домен, тип). Не ставь ниже 30 с без веской причины.">Мин. интервал прогрева, с</label><input type="number" id="sMinRef" min="10" max="600"></div>
      <div class="fg"><label class="tiphint" data-tip="Максимальная пауза между проверками, даже если TTL домена очень большой.">Макс. интервал прогрева, с</label><input type="number" id="sMaxRef" min="60" max="86400"></div>
      <div class="fg"><label class="tiphint" data-tip="Через сколько дней неактивности удалять незакреплённые домены (0 — отключить автоочистку).">Автоочистка неактивных, дн.</label><input type="number" id="sStale" min="0" max="365"></div>
      <div class="fg"><label class="tiphint" data-tip="Максимальное число кандидатов, которое удерживается в памяти карантина (50–5000).">Буфер карантина</label><input type="number" id="sQMax" min="50" max="5000"></div>
      <div class="fg"><label class="tiphint" data-tip="Если включён Эко-режим, незакреплённые домены старше этого срока засыпают до нового обращения клиента.">Окно эко-режима, ч</label><input type="number" id="sEcoH" min="1" max="720"></div>
      <div class="fg"><label class="tiphint" data-tip="Фильтр Client ID через запятую (например: naskell-keenetic). Пустое поле — учитывать всех зашифрованных DoH/DoT/DoQ клиентов.">ClientID фильтр (через запятую)</label><input type="text" id="sCids" placeholder="Пусто = все DoH/DoT/DoQ"></div>
      <div class="fg"><label class="tiphint" data-tip="Минимальная важность событий, попадающих в events.log и журнал панели. INFO — оптимально для постоянной работы; DEBUG — для точечной диагностики.">Уровень журнала (LOG_LEVEL)</label>
        <select id="sLogLvl">
          <option value="DEBUG">DEBUG (подробный)</option>
          <option value="INFO">INFO (обычный)</option>
          <option value="WARN">WARN (сбои и предупреждения)</option>
          <option value="ERROR">ERROR (только ошибки)</option>
        </select>
      </div>
    </div>
    <div class="msg" id="sMsg"></div>
    <div class="msect">
      <h3>Обслуживание и бэкап</h3>
      <div class="btns">
        <button class="sec sm" onclick="rereadLog()" data-tip="Заново считывает последние 16 МБ querylog.json для обновления графиков, Cache Hit %, аналитики и заполнения новых слотов.">Перечитать хвост лога</button>
        <button class="sec sm" onclick="exportBackup()" data-tip="Скачивает JSON-файл с настройками, игнор-листом, списком доменов, звёздочками и паузами.">Экспорт JSON</button>
        <button class="sec sm" onclick="document.getElementById('impFile').click()" data-tip="Загружает ранее сохранённый бэкап JSON и бережно объединяет его с текущей базой.">Импорт JSON</button>
        <input type="file" id="impFile" accept=".json,application/json" style="display:none" onchange="importBackup(this)">
        <button class="danger sm" onclick="resetStats()" data-tip="Обнуляет счётчики открытий, среднее время, 24-часовой график и аналитику, но СОХРАНЯЕТ домены, звёздочки, игнор-лист и настройки.">Сбросить счётчики</button>
      </div>
    </div>
    <div class="msect">
      <h3>Виджет для Homepage и мониторинг</h3>
      <div class="mini">Компактный JSON-срез доступен по адресу <code class="inline" id="sumUrl">http://127.0.0.1:8088/api/summary</code> (поля: <code class="inline">ok</code>, <code class="inline">total</code>, <code class="inline">cache_hit_pct</code>, <code class="inline">client_p95_ms</code>, <code class="inline">log_warn_count</code>, <code class="inline">log_err_count</code>, <code class="inline">last_error</code>). Журнал JSON: <code class="inline">/api/logs?level=WARN&amp;limit=50</code>.</div>
    </div>
    <div class="mfoot">
      <button class="sec" onclick="closeSettings()">Закрыть</button>
      <button onclick="saveSettings()">Сохранить настройки</button>
    </div>
  </div>
</div>

<div id="tooltip"></div>

<script>
const EYE_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_SVG = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>';
const BAN_SVG = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="4.9" y1="4.9" x2="19.1" y2="19.1"/></svg>';
const PAUSE_SVG = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="9" y1="5" x2="9" y2="19"/><line x1="15" y1="5" x2="15" y2="19"/></svg>';
const PLAY_SVG = '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><polygon points="6 4 20 12 6 20 6 4"/></svg>';

const TABS = ['domains', 'quarantine', 'ignore', 'analytics', 'logs'];
let lastData = null;
let topExpanded = false;
let showHiddenTop = false;
let savedTab = localStorage.getItem('activeTab') || 'domains';
let activeTab = TABS.includes(savedTab) ? savedTab : 'domains';
let chartOpen = localStorage.getItem('chartOpen') !== '0';
let logsPaused = false;
let logDebugOn = false;
let logTimer = null;

const tipEl = document.getElementById('tooltip');
let tipTarget = null;
function placeTip(e) {
  const pad = 12;
  const w = tipEl.offsetWidth || 240;
  const h = tipEl.offsetHeight || 48;
  let x = e.clientX + 14;
  let y = e.clientY + 14;
  if (x + w + pad > window.innerWidth) x = Math.max(pad, e.clientX - w - 12);
  if (y + h + pad > window.innerHeight) y = Math.max(pad, e.clientY - h - 12);
  tipEl.style.left = x + 'px';
  tipEl.style.top = y + 'px';
}
document.addEventListener('mouseover', e => {
  const t = e.target.closest ? e.target.closest('[data-tip]') : null;
  if (!t) return;
  const text = t.getAttribute('data-tip');
  if (!text) return;
  tipTarget = t;
  tipEl.textContent = text;
  tipEl.classList.add('show');
  placeTip(e);
});
document.addEventListener('mousemove', e => {
  if (tipTarget && tipEl.classList.contains('show')) placeTip(e);
});
document.addEventListener('mouseout', e => {
  if (!tipTarget) return;
  const rel = e.relatedTarget;
  if (rel && tipTarget.contains(rel)) return;
  tipTarget = null;
  tipEl.classList.remove('show');
});
window.addEventListener('scroll', () => { tipTarget = null; tipEl.classList.remove('show'); }, true);

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function ago(ts, now) {
  if (!ts) return '—';
  const s = Math.max(0, now - ts);
  if (s < 60) return s + ' с назад';
  if (s < 3600) return Math.floor(s/60) + ' мин назад';
  if (s < 86400) return Math.floor(s/3600) + ' ч назад';
  return Math.floor(s/86400) + ' дн назад';
}
function fmtCountdown(nextDue, now, item) {
  if (item.paused) return '<span class="warn">пауза</span>';
  if (item.sleeping) return '<span style="color:#a78bfa">спит</span>';
  if (lastData && lastData.paused) return '<span class="warn">пауза</span>';
  if (!nextDue || nextDue <= now) return '<span class="ok">скоро</span>';
  const s = nextDue - now;
  if (s < 60) return s + ' с';
  return Math.floor(s/60) + 'м ' + (s%60) + 'с';
}
function srcLabel(s) {
  if (s === 'querylog') return '<span class="badge querylog">log</span>';
  if (s === 'manual') return '<span class="badge manual">ручн.</span>';
  return '<span class="badge">база</span>';
}
function msClass(ms) {
  if (ms === null || ms === undefined) return 'muted';
  if (ms < 15) return 'ok';
  if (ms <= 60) return '';
  return 'warn';
}
function hitClass(p) {
  if (p === null || p === undefined) return 'muted';
  if (p >= 60) return 'ok';
  if (p >= 30) return '';
  return 'warn';
}
function toggleTop() { topExpanded = !topExpanded; render(); }
function toggleShowHidden() { showHiddenTop = !showHiddenTop; render(); }
function applyChartState() {
  document.getElementById('chartBox').classList.toggle('hidden', !chartOpen);
  document.getElementById('chartToggleBtn').textContent = chartOpen ? 'Свернуть' : 'Развернуть';
}
function toggleChart() {
  chartOpen = !chartOpen;
  localStorage.setItem('chartOpen', chartOpen ? '1' : '0');
  applyChartState();
}
function applyTabClasses() {
  for (const k of TABS) {
    const cap = k.charAt(0).toUpperCase() + k.slice(1);
    document.getElementById('pane' + cap).classList.toggle('hidden', k !== activeTab);
    document.getElementById('tab' + cap).classList.toggle('active', k === activeTab);
  }
}
function showTab(name) {
  if (!TABS.includes(name)) name = 'domains';
  activeTab = name;
  localStorage.setItem('activeTab', name);
  tipTarget = null; tipEl.classList.remove('show');
  applyTabClasses();
  if (name === 'logs') loadLogs();
  else render();
}

function renderChart(series) {
  const wrap = document.getElementById('chartWrap');
  const hasAny = series && series.some(x => x.tot > 0);
  if (!hasAny) {
    wrap.innerHTML = '<div class="empty">Почасовых клиентских данных пока нет — нажми <button class="sec sm" onclick="rereadLog()">Перечитать лог</button>, чтобы сразу заполнить график из текущего querylog.json.</div>';
    return;
  }
  const W = 960, H = 175, L = 42, R = 42, T = 16, B = 24;
  const cw = W - L - R, ch = H - T - B;
  const n = series.length;
  const step = cw / n;
  const bw = Math.max(8, step - 6);
  const maxTot = Math.max(10, ...series.map(x => x.non_filt));

  let svg = `<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">`;
  for (const frac of [0, 0.5, 1]) {
    const y = T + ch * (1 - frac);
    svg += `<line x1="${L}" y1="${y}" x2="${W-R}" y2="${y}" stroke="#334155" stroke-dasharray="3,3" stroke-width="1"/>`;
    svg += `<text x="${L-6}" y="${y+3}" fill="#64748b" font-size="10" text-anchor="end">${Math.round(maxTot*frac)}</text>`;
    svg += `<text x="${W-R+6}" y="${y+3}" fill="#4ade80" font-size="10" text-anchor="start">${Math.round(100*frac)}%</text>`;
  }

  let pts = [];
  for (let i = 0; i < n; i++) {
    const p = series[i];
    const cx = L + i * step + step / 2;
    const bh = (p.non_filt / maxTot) * ch;
    const by = T + ch - bh;
    if (bh > 0) {
      svg += `<rect x="${cx - bw/2}" y="${by}" width="${bw}" height="${bh}" rx="3" fill="rgba(56,189,248,0.42)"/>`;
    }
    const hh = String(new Date(p.h * 1000).getHours()).padStart(2, '0');
    if (i % 2 === 0 || i === n - 1) {
      svg += `<text x="${cx}" y="${H-6}" fill="#94a3b8" font-size="10" text-anchor="middle">${hh}:00</text>`;
    }
    if (p.hit_pct !== null && p.hit_pct !== undefined) {
      const ly = T + ch * (1 - p.hit_pct / 100);
      pts.push({cx, ly, p});
    }
  }
  if (pts.length >= 2) {
    const dstr = pts.map((q, idx) => `${idx===0?'M':'L'}${q.cx.toFixed(1)},${q.ly.toFixed(1)}`).join(' ');
    svg += `<path d="${dstr}" fill="none" stroke="#22c55e" stroke-width="2.2" stroke-linejoin="round"/>`;
  }
  for (const q of pts) {
    svg += `<circle cx="${q.cx.toFixed(1)}" cy="${q.ly.toFixed(1)}" r="3.2" fill="#22c55e" stroke="#0f172a" stroke-width="1"/>`;
  }
  for (let i = 0; i < n; i++) {
    const p = series[i];
    const dt = new Date(p.h * 1000);
    const lbl = String(dt.getHours()).padStart(2, '0') + ':00';
    const tip = `${lbl}\nЗапросы (без рекламы): ${p.non_filt}\nПопаданий в кэш: ${p.hits} (${p.hit_pct ?? '—'}%)\nПромахов (miss): ${p.misses}\nЗаблокировано AGH: ${p.filt}\nСр. задержка: ${p.avg_ms ?? '—'} мс\nОтветов с TTL 30 с: ${p.opt30}`;
    svg += `<rect x="${L + i * step}" y="${T}" width="${step}" height="${ch}" fill="transparent" data-tip="${esc(tip)}"/>`;
  }
  svg += `</svg>`;
  wrap.innerHTML = svg;
}

function renderTop(items) {
  const visible = items.filter(x => !x.hide_top).sort((a,b) => (b.hits - a.hits) || a.domain.localeCompare(b.domain));
  const hidden = items.filter(x => x.hide_top).sort((a,b) => (b.hits - a.hits) || a.domain.localeCompare(b.domain));
  if (showHiddenTop && hidden.length === 0) showHiddenTop = false;

  let visTotalHits = 0, visMsSum = 0, visMsCnt = 0;
  for (const x of visible) {
    visTotalHits += x.hits || 0;
    if (x.ms_count > 0 && typeof x.ms_sum === 'number') {
      visMsSum += x.ms_sum;
      visMsCnt += x.ms_count;
    }
  }
  const visAvgMs = visMsCnt > 0 ? Math.round(visMsSum / visMsCnt) : null;
  const metaEl = document.getElementById('topMeta');
  if (showHiddenTop) metaEl.textContent = `Скрыты из топа: ${hidden.length} (продолжают греться)`;
  else metaEl.textContent = `Открытий (видимые): ${visTotalHits} · Ср. мс: ${visAvgMs !== null ? visAvgMs + ' мс' : '—'}${hidden.length ? ' · Скрыто: ' + hidden.length : ''}`;

  const list = showHiddenTop ? hidden : visible;
  const denomHits = showHiddenTop ? hidden.reduce((s, x) => s + (x.hits || 0), 0) : visTotalHits;
  const maxHits = list.length ? Math.max(1, list[0].hits) : 1;
  const limit = showHiddenTop ? list.length : (topExpanded ? Math.min(20, list.length) : 5);
  const shown = list.slice(0, limit);

  const topBtn = document.getElementById('topBtn');
  if (showHiddenTop || visible.length <= 5) topBtn.style.display = 'none';
  else { topBtn.style.display = 'inline-block'; topBtn.textContent = topExpanded ? 'Свернуть' : `Показать больше (топ-${Math.min(20, visible.length)})`; }

  const hidBtn = document.getElementById('hidBtn');
  if (hidden.length > 0 || showHiddenTop) {
    hidBtn.style.display = 'inline-block';
    hidBtn.textContent = showHiddenTop ? '← Вернуться к топу' : `Скрытые из топа (${hidden.length})`;
    hidBtn.className = showHiddenTop ? 'morelink hidlink active' : 'morelink hidlink';
  } else hidBtn.style.display = 'none';

  const body = document.getElementById('topBody');
  if (!shown.length) {
    body.innerHTML = items.length ? '<div class="empty">Все домены скрыты из топа.</div>' : '<div class="empty">Список пока пуст — ждём записей из querylog.json.</div>';
    return;
  }
  body.innerHTML = shown.map(x => {
    const d = esc(x.domain);
    const pct = denomHits > 0 ? ((x.hits / denomHits) * 100).toFixed(1) : '0.0';
    const barW = x.hits > 0 ? Math.max(2, Math.round((x.hits / maxHits) * 100)) : 0;
    const avgTxt = x.avg_ms !== null && x.avg_ms !== undefined ? `${x.avg_ms} мс` : '—';
    const eyeTip = x.hide_top ? 'Вернуть в топ' : 'Скрыть из блока топа (домен продолжит греться)';
    const pinMark = x.pinned ? '<span class="pindot" data-tip="Закреплён от вытеснения и эко-режима"></span>' : '';
    return `
      <div class="trow ${x.hide_top?'dim':''}">
        <div class="tdom">
          <button class="ticon-btn ${x.hide_top?'off':''}" data-tip="${eyeTip}" data-d="${d}" onclick="toggleHideTop(this.dataset.d)">${x.hide_top ? EYE_OFF_SVG : EYE_SVG}</button>
          ${pinMark}
          <span class="tname" data-tip="${d}">${d}</span>
        </div>
        <div class="treq">
          <span class="tnum">${x.hits} <span class="muted">(${pct}%)</span></span>
          <div class="barwrap"><div class="barfill" style="width:${barW}%"></div></div>
        </div>
        <div class="tms ${msClass(x.avg_ms)}">${avgTxt}</div>
      </div>`;
  }).join('');
}

function renderPills(types, enabledTypes) {
  const order = ['A', 'HTTPS', 'AAAA'];
  const keys = Object.keys(types).sort((a, b) => (order.indexOf(a) === -1 ? 9 : order.indexOf(a)) - (order.indexOf(b) === -1 ? 9 : order.indexOf(b)));
  return '<span class="tpills">' + keys.map(k => {
    const t = types[k];
    const isEn = enabledTypes ? !!enabledTypes[k] : true;
    const cls = !isEn ? 'dis' : (t.ok === true ? (t.note === 'NXDOMAIN' ? 'warnpill' : 'ok') : (t.ok === false ? 'err' : ''));
    const ms = t.ms !== null && t.ms !== undefined ? `${t.ms}мс` : '…';
    const ttl = t.ttl !== null && t.ttl !== undefined ? `·${t.ttl}с` : '';
    const extra = ((t.ok === false && t.note) || t.note === 'NXDOMAIN') ? `·${t.note}` : (t.note === 'nodata' ? '·∅' : '');
    const stTxt = !isEn ? 'ОТКЛЮЧЁН тумблером' : (t.note === 'NXDOMAIN' ? 'NXDOMAIN (не существует)' : (t.ok===true?'OK':t.ok===false?'ОШИБКА':'Ожидание'));
    const tip = `${k}: ${stTxt}${t.note?' ('+t.note+')':''}\nПоследний: ${t.ms ?? '—'} мс · Замеров: ${t.ms_count || 0}\nTTL: ${t.ttl ?? '—'} с`;
    return `<span class="tpill ${cls}" data-tip="${esc(tip)}">${k} ${ms}${ttl}${extra}</span>`;
  }).join('') + '</span>';
}

function renderQuarantine() {
  if (!lastData) return;
  const q = document.getElementById('qSearch').value.trim().toLowerCase();
  const minH = lastData.settings.min_hits;
  const list = (lastData.quarantine_items || []).filter(x => !q || x.domain.includes(q));
  document.getElementById('qMeta').textContent = `В карантине всего: ${lastData.quarantine_count} (порог входа: ${minH}+ открытий)`;
  document.getElementById('qb').innerHTML = list.length ? list.map(x => {
    const d = esc(x.domain);
    const pct = Math.min(100, Math.round((x.hits / Math.max(1, minH)) * 100));
    return `<tr>
      <td>${d}</td>
      <td>${x.hits} / ${minH} <span class="muted">(${pct}%)</span></td>
      <td>${x.types.map(t => `<span class="tpill">${esc(t)}</span>`).join(' ')}</td>
      <td class="muted">${ago(x.last_seen, lastData.now)}</td>
      <td style="text-align:right"><span class="actions">
        <button class="icon go" data-tip="Досрочно перенести в основу и закрепить (не дожидаясь порога)." data-d="${d}" onclick="promoteQ(this.dataset.d)">+</button>
        <button class="icon ban" data-tip="Отправить в игнор-лист, чтобы никогда не попал в прогрев." data-d="${d}" onclick="ignoreDom(this.dataset.d)">${BAN_SVG}</button>
      </span></td>
    </tr>`;
  }).join('') : '<tr><td colspan="5" class="muted" style="text-align:center;padding:16px">Карантин пуст</td></tr>';
}

function renderIgnore() {
  if (!lastData) return;
  const list = lastData.ignore_list || [];
  document.getElementById('igBody').innerHTML = list.length
    ? '<div class="igchips">' + list.map(x => {
        const s = esc(x);
        return `<span class="igchip"><span>${s}</span><button class="icon del" data-tip="Убрать из игнор-листа (снова сможет захватываться)." data-d="${s}" onclick="delIgnore(this.dataset.d)">✕</button></span>`;
      }).join('') + '</div>'
    : '<div class="empty">Игнор-лист пуст. Нажми иконку ⊘ в таблице доменов или карантине, либо добавь шаблон выше.</div>';
}

function renderAnalytics() {
  if (!lastData) return;
  document.getElementById('abZones').innerHTML = (lastData.zones || []).length
    ? lastData.zones.map(z => `<tr><td>${esc(z.zone)}</td><td style="text-align:right">${z.count}</td></tr>`).join('')
    : '<tr><td colspan="2" class="muted">Нет данных</td></tr>';
  document.getElementById('abClients').innerHTML = (lastData.clients || []).length
    ? lastData.clients.map(c => `<tr><td>${esc(c.cid)}</td><td style="text-align:right">${c.tot}</td><td style="text-align:right" class="${hitClass(c.hit_pct)}">${c.hit_pct ?? '—'}${c.hit_pct!==null?'%':''}</td><td style="text-align:right" class="${msClass(c.avg_ms)}">${c.avg_ms ?? '—'}</td></tr>`).join('')
    : '<tr><td colspan="4" class="muted">Нет данных — нажми «Перечитать лог»</td></tr>';
  document.getElementById('abUp').innerHTML = (lastData.upstreams || []).length
    ? lastData.upstreams.map(u => `<tr><td>${esc(u.upstream)}</td><td style="text-align:right">${u.cnt}</td><td style="text-align:right" class="${msClass(u.avg_ms)}">${u.avg_ms ?? '—'}</td></tr>`).join('')
    : '<tr><td colspan="3" class="muted">Нет данных — нажми «Перечитать лог»</td></tr>';
  document.getElementById('abSlow').innerHTML = (lastData.slow_domains || []).length
    ? lastData.slow_domains.map(s => `<tr><td>${esc(s.domain)}</td><td style="text-align:right">${s.cnt}</td><td style="text-align:right" class="${msClass(s.avg_ms)}">${s.avg_ms}</td><td style="text-align:right" class="muted">${s.max_ms}</td></tr>`).join('')
    : '<tr><td colspan="4" class="muted">Нет данных — нажми «Перечитать лог»</td></tr>';
}

function scheduleLoadLogs() {
  clearTimeout(logTimer);
  logTimer = setTimeout(loadLogs, 150);
}
function toggleLogsPause() {
  logsPaused = !logsPaused;
  const b = document.getElementById('btnLogPause');
  b.textContent = logsPaused ? 'Возобновить ленту' : 'Пауза ленты';
  b.className = logsPaused ? 'sec sm paused' : 'sec sm';
  if (!logsPaused) loadLogs();
}
async function toggleDebugLog() {
  const next = logDebugOn ? 'INFO' : 'DEBUG';
  await postJson('/api/logs/level', {level: next});
  loadLogs();
  load();
}
function downloadLogs() { window.location = '/api/logs/download' + (getToken() ? '?token=' + encodeURIComponent(getToken()) : ''); }
async function clearLogs() {
  if (!confirm('Очистить журнал событий и удалить файлы events.log?')) return;
  await postJson('/api/logs/clear');
  loadLogs();
  load();
}
async function loadLogs() {
  try {
    const lvl = document.getElementById('logLvlFilter').value;
    const cat = document.getElementById('logCatFilter').value;
    const q = document.getElementById('logSearch').value.trim();
    const params = new URLSearchParams({level: lvl, cat: cat, q: q, limit: '250'});
    const r = await guardedFetch('/api/logs?' + params.toString());
    const d = await r.json();
    logDebugOn = (d.log_level === 'DEBUG');
    const dbgBtn = document.getElementById('btnLogDebug');
    if (dbgBtn) {
      dbgBtn.className = 'pillbtn ' + (logDebugOn ? 'warnon' : 'off');
      dbgBtn.innerHTML = `<span class="pdot"></span>${logDebugOn ? 'DEBUG: ВКЛ' : 'DEBUG: ВЫКЛ'}`;
    }
    const kb = ((d.log_size_bytes || 0) / 1024).toFixed(1);
    document.getElementById('logMeta').textContent =
      `Показано: ${d.items.length} из ${d.total_buf} · Файл: ${d.log_file} (${kb} КБ) · Уровень: ${d.log_level} · WARN: ${d.warn_count} · ERROR: ${d.err_count}`;
    document.getElementById('lb').innerHTML = d.items.length ? d.items.map(ev => {
      return `<tr>
        <td class="nowrap muted">${esc(ev.ts)}</td>
        <td class="nowrap"><span class="lb ${esc(ev.lvl)}">${esc(ev.lvl)}</span></td>
        <td class="nowrap"><span class="cattag">${esc(ev.cat)}</span></td>
        <td>${esc(ev.msg)}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">Событий по выбранному фильтру пока нет</td></tr>';
  } catch (e) {}
}

function render() {
  if (!lastData) return;
  document.getElementById('tcDomains').textContent = `(${lastData.total_count})`;
  document.getElementById('tcQuar').textContent = `(${lastData.quarantine_count})`;
  document.getElementById('tcIgn').textContent = `(${lastData.ignore_count})`;

  if (activeTab === 'quarantine') { renderQuarantine(); return; }
  if (activeTab === 'ignore') { renderIgnore(); return; }
  if (activeTab === 'analytics') { renderAnalytics(); return; }
  if (activeTab === 'logs') return;

  renderTop(lastData.items);
  const q = document.getElementById('searchBox').value.trim().toLowerCase();
  const mode = document.getElementById('sortBy').value;
  const onlyErr = document.getElementById('onlyErr').checked;
  let items = lastData.items.filter(x => (!q || x.domain.includes(q)) && (!onlyErr || x.ok !== true));
  if (mode === 'hits') items.sort((a,b) => (b.hits - a.hits) || a.domain.localeCompare(b.domain));
  else if (mode === 'errors') { const r = x => x.ok === false ? 0 : (x.ok === null ? 1 : 2); items.sort((a,b) => (r(a) - r(b)) || a.domain.localeCompare(b.domain)); }
  else if (mode === 'ttl') items.sort((a,b) => ((a.min_ttl ?? 999999) - (b.min_ttl ?? 999999)) || a.domain.localeCompare(b.domain));
  else if (mode === 'next') items.sort((a,b) => ((a.next_due || 9999999999) - (b.next_due || 9999999999)) || a.domain.localeCompare(b.domain));
  else if (mode === 'name') items.sort((a,b) => a.domain.localeCompare(b.domain));
  else if (mode === 'avg') items.sort((a,b) => ((b.avg_ms ?? -1) - (a.avg_ms ?? -1)) || a.domain.localeCompare(b.domain));
  else items.sort((a,b) => (b.pinned - a.pinned) || (b.last_seen - a.last_seen));

  const et = lastData.settings.enabled_types;
  document.getElementById('tb').innerHTML = items.length ? items.map(x => {
    const d = esc(x.domain);
    const hidBadge = x.hide_top ? '<span class="badge hid" data-tip="Скрыт из блока топа (прогрев продолжается)">скрыт</span>' : '';
    const pauBadge = x.paused ? '<span class="badge pau" data-tip="Прогрев этого домена временно остановлен вручную">пауза</span>' : '';
    const slpBadge = (!x.paused && x.sleeping) ? '<span class="badge sleep" data-tip="Спит в эко-режиме — проснётся при новом обращении клиента">спит</span>' : '';
    const rowCls = (x.hide_top ? 'hidrow ' : '') + ((x.paused || x.sleeping) ? 'dimrow' : '');
    const ttlTxt = x.min_ttl !== null && x.min_ttl !== undefined ? `${x.min_ttl} с` : '—';
    return `
    <tr class="${rowCls}">
      <td>${d}${srcLabel(x.source)}${hidBadge}${pauBadge}${slpBadge}</td>
      <td>${renderPills(x.types, et)}</td>
      <td class="${msClass(x.avg_ms)}">${x.avg_ms!==null && x.avg_ms!==undefined ? x.avg_ms + ' мс' : '—'}</td>
      <td class="muted">${ttlTxt}</td>
      <td class="muted">${fmtCountdown(x.next_due, lastData.now, x)}</td>
      <td>${x.hits}</td>
      <td class="muted">${ago(x.last_seen, lastData.now)}</td>
      <td style="text-align:right">
        <span class="actions">
          <button class="icon ${x.hide_top?'active':''}" data-tip="${x.hide_top?'Вернуть в топ':'Скрыть из топа (продолжит греться)'}" data-d="${d}" onclick="toggleHideTop(this.dataset.d)">${x.hide_top ? EYE_OFF_SVG : EYE_SVG}</button>
          <button class="icon ${x.paused?'active':''}" data-tip="${x.paused?'Возобновить прогрев этого домена':'Поставить только этот домен на паузу (останется в статистике)'}" data-d="${d}" onclick="toggleDomPause(this.dataset.d)">${x.paused ? PLAY_SVG : PAUSE_SVG}</button>
          <button class="icon ${x.pinned?'active':''}" data-tip="${x.pinned?'Открепить домен':'Закрепить (защищает от вытеснения и сна в эко-режиме)'}" data-d="${d}" onclick="togglePin(this.dataset.d)">${x.pinned?'★':'☆'}</button>
          <button class="icon ban" data-tip="Удалить и добавить в игнор-лист (больше не вернётся сам)" data-d="${d}" onclick="ignoreDom(this.dataset.d)">${BAN_SVG}</button>
          <button class="icon del" data-tip="Просто удалить из базы (после ${lastData.settings.min_hits} открытий может вернуться снова)" data-d="${d}" onclick="delDomain(this.dataset.d)">✕</button>
        </span>
      </td>
    </tr>`;
  }).join('') : '<tr><td colspan="8" class="muted" style="text-align:center;padding:18px">Ничего не найдено</td></tr>';
}

async function load() {
  try {
    const r = await guardedFetch('/api/status');
    const d = await r.json();
    lastData = d;
    const s = d.settings;
    logDebugOn = (d.log_level === 'DEBUG');
    const pauseLbl = d.paused ? ' · ПАУЗА' : '';
    const capLbl = s.capture_enabled ? '' : ' · СПИСОК ЗАМОРОЖЕН';
    const ecoLbl = s.eco_mode ? ` · ЭКО ${s.eco_hours}ч` : '';
    document.getElementById('cfg').textContent = `Лимит: ${s.max_domains} · Карантин: ${s.min_hits}+ откр. · TTL: ${s.min_refresh} с–${Math.round(s.max_refresh/60)} мин · Лог: ${d.log_level}${ecoLbl}${capLbl}${pauseLbl}`;

    const lc = document.getElementById('tcLogs');
    if (d.log_err_count > 0) lc.innerHTML = `<span class="badge errb" title="Ошибок ERROR в буфере журнала">${d.log_err_count}</span>`;
    else if (d.log_warn_count > 0) lc.innerHTML = `<span class="badge warnb" title="Предупреждений WARN в буфере журнала">${d.log_warn_count}</span>`;
    else lc.textContent = '';

    const dot = document.getElementById('liveDot');
    dot.className = 'dot ' + (!d.log_active ? 'err' : (d.paused ? 'paused' : ''));
    const bp = document.getElementById('btnPause');
    bp.textContent = d.paused ? 'Возобновить' : 'Пауза';
    bp.className = d.paused ? 'sec paused' : 'sec';

    const tc = document.getElementById('tglCap');
    tc.className = 'pillbtn ' + (s.capture_enabled ? 'on' : 'warnon');
    document.getElementById('tglCapTxt').textContent = s.capture_enabled ? 'Автозахват: ВКЛ' : 'Список заморожен';
    for (const t of ['A','HTTPS','AAAA']) {
      document.getElementById('tgl' + t).className = 'pillbtn ' + (s.enabled_types[t] ? 'on' : 'off');
    }
    const te = document.getElementById('tglEco');
    te.className = 'pillbtn ' + (s.eco_mode ? 'warnon' : 'off');
    document.getElementById('tglEcoTxt').textContent = s.eco_mode ? `Эко: ${s.eco_hours}ч` : 'Эко-режим: ВЫКЛ';
    const br = document.getElementById('btnReread');
    br.disabled = d.rereading;
    br.textContent = d.rereading ? '↻ Читаю лог...' : '↻ Перечитать лог';

    const stEl = document.getElementById('st');
    stEl.textContent = d.rereading ? 'Чтение лога...' : (d.running ? 'В процессе...' : (d.paused ? 'На паузе' : 'Готов'));
    stEl.className = 'val ' + (d.paused ? 'warn' : '');
    document.getElementById('stSub').textContent = `${d.pairs_active} активн. пар · ${d.warmup_rpm} запр./мин`;

    const sn = document.getElementById('sn');
    sn.textContent = d.log_active ? `Активен (+${d.auto_added})` : 'Нет файла';
    sn.className = 'val ' + (d.log_active ? 'ok' : 'err');
    const ageTxt = d.log_age_s !== null ? (d.log_age_s < 60 ? `${d.log_age_s} с назад` : `${Math.floor(d.log_age_s/60)} мин назад`) : '—';
    document.getElementById('snSub').textContent = `Обновлён: ${ageTxt} · Карантин: ${d.quarantine_count}`;

    document.getElementById('ok').textContent = `${d.ok_count} / ${d.total_count}`;
    document.getElementById('okSub').textContent = `Ош./ож.: ${d.total_count - d.ok_count} · Спит: ${d.sleeping_count} · Пауза: ${d.paused_dom_count}`;

    const ch = document.getElementById('chit');
    ch.textContent = d.cache_hit_pct !== null ? `${d.cache_hit_pct}%` : '—';
    ch.className = 'val ' + hitClass(d.cache_hit_pct);
    document.getElementById('chitSub').textContent = d.client_queries_24h > 0 ? `${d.client_hits_24h} из ${d.client_queries_24h} запр. (блок: ${d.client_filt_24h})` : 'Нет данных — жми «Перечитать лог»';

    const cl = document.getElementById('clat');
    cl.textContent = d.client_avg_ms !== null ? `${d.client_avg_ms} мс` : '—';
    cl.className = 'val ' + msClass(d.client_avg_ms);
    document.getElementById('clatSub').textContent = `p95: ${d.client_p95_ms ?? '—'} мс · hit: ${d.hit_avg_ms ?? '—'} / miss: ${d.miss_avg_ms ?? '—'}`;

    document.getElementById('opt30').textContent = `${d.opt30_1h} / ${d.opt30_24h}`;
    document.getElementById('opt30Sub').textContent = `1ч / 24ч · Пачка: ${d.duration_s} с (${d.last_batch} пар)`;

    document.getElementById('ev').textContent = `${d.evicted_count}`;
    document.getElementById('evSub').textContent = `Блоки AGH: ${d.filtered_skipped} · Игнор: ${d.ignore_count}`;

    document.getElementById('lr').textContent = d.last_run;
    document.getElementById('lrSub').textContent = `Строк: ${d.log_lines} · Лок. ср.: ${d.warmup_avg_ms ?? '—'} мс`;
    document.getElementById('btnRun').disabled = d.running;

    if (chartOpen) renderChart(d.hourly_24h);
    render();
    if (activeTab === 'logs' && !logsPaused) loadLogs();
  } catch (e) {}
}

function getToken(){ try { return localStorage.getItem('dw_token') || ''; } catch(e) { return ''; } }
function setToken(t){ try { localStorage.setItem('dw_token', t || ''); } catch(e) {} }
async function guardedFetch(url, opts){
  opts = opts || {};
  const mk = () => {
    const o = Object.assign({}, opts);
    o.headers = Object.assign({}, opts.headers || {});
    const t = getToken();
    if (t) o.headers['X-Auth-Token'] = t;
    return o;
  };
  let r = await fetch(url, mk());
  if (r.status === 401) {
    const t = window.prompt('Panel access token (printed by install.sh, stored as AUTH_TOKEN):');
    if (t && t.trim()) { setToken(t.trim()); r = await fetch(url, mk()); }
  }
  return r;
}
async function postJson(url, body={}) {
  const r = await guardedFetch(url, {method:'POST', body:JSON.stringify(body), headers:{'Content-Type':'application/json'}});
  return await r.json();
}
async function triggerRun() { await postJson('/api/run'); load(); }
async function togglePause() { await postJson('/api/pause'); load(); }
async function toggleCapture() { await postJson('/api/capture/toggle'); load(); }
async function toggleEco() { await postJson('/api/eco/toggle'); load(); }
async function toggleType(t) {
  const res = await postJson('/api/types/toggle', {type: t});
  if (!res.ok) alert(res.error || 'Нельзя отключить последний активный тип');
  load();
}
async function rereadLog() { await postJson('/api/maintenance/reread_log'); load(); }
async function addDomain() {
  const inp = document.getElementById('newDomain');
  const msg = document.getElementById('msg');
  const val = inp.value.trim(); if (!val) return;
  const res = await postJson('/api/domains/add', {domain: val});
  if (!res.ok) { msg.className = 'msg'; msg.textContent = res.error || 'Ошибка добавления'; return; }
  msg.className = 'msg ok'; msg.textContent = `Добавлен и закреплён: ${val}`; inp.value = ''; load();
}
async function toggleHideTop(domain) { await postJson('/api/domains/hide_top', {domain}); load(); }
async function toggleDomPause(domain) { await postJson('/api/domains/pause', {domain}); load(); }
async function togglePin(domain) { await postJson('/api/domains/pin', {domain}); load(); }
async function delDomain(domain) { await postJson('/api/domains/del', {domain}); load(); }
async function ignoreDom(domain) { await postJson('/api/domains/ignore', {domain}); load(); }
async function promoteQ(domain) { await postJson('/api/quarantine/promote', {domain}); load(); }
async function addIgnoreManual() {
  const inp = document.getElementById('igInput');
  const msg = document.getElementById('igMsg');
  const val = inp.value.trim(); if (!val) return;
  const res = await postJson('/api/ignore/add', {pattern: val});
  if (!res.ok) { msg.className = 'msg'; msg.textContent = res.error || 'Неверный шаблон'; return; }
  msg.className = 'msg ok'; msg.textContent = `Добавлен в игнор: ${res.pattern} (удалено из базы: ${res.removed})`; inp.value = ''; load();
}
async function delIgnore(pattern) { await postJson('/api/ignore/del', {pattern}); load(); }

function openSettings() {
  if (!lastData) return;
  const s = lastData.settings;
  document.getElementById('sMaxDom').value = s.max_domains;
  document.getElementById('sMinHits').value = s.min_hits;
  document.getElementById('sMinRef').value = s.min_refresh;
  document.getElementById('sMaxRef').value = s.max_refresh;
  document.getElementById('sStale').value = s.stale_days;
  document.getElementById('sQMax').value = s.quarantine_max;
  document.getElementById('sEcoH').value = s.eco_hours;
  document.getElementById('sCids').value = s.allowed_cids || '';
  document.getElementById('sLogLvl').value = s.log_level || 'INFO';
  document.getElementById('sumUrl').textContent = location.origin + '/api/summary';
  document.getElementById('sMsg').textContent = '';
  document.getElementById('setModal').classList.remove('hidden');
}
function closeSettings() { document.getElementById('setModal').classList.add('hidden'); }
async function saveSettings() {
  const payload = {
    max_domains: Number(document.getElementById('sMaxDom').value),
    min_hits: Number(document.getElementById('sMinHits').value),
    min_refresh: Number(document.getElementById('sMinRef').value),
    max_refresh: Number(document.getElementById('sMaxRef').value),
    stale_days: Number(document.getElementById('sStale').value),
    quarantine_max: Number(document.getElementById('sQMax').value),
    eco_hours: Number(document.getElementById('sEcoH').value),
    allowed_cids: document.getElementById('sCids').value,
    log_level: document.getElementById('sLogLvl').value,
  };
  const res = await postJson('/api/settings', payload);
  const msg = document.getElementById('sMsg');
  if (!res.ok) { msg.className = 'msg'; msg.textContent = res.error || 'Ошибка сохранения'; return; }
  msg.className = 'msg ok'; msg.textContent = 'Сохранено и применено!';
  load();
  if (activeTab === 'logs') loadLogs();
  setTimeout(closeSettings, 650);
}
async function resetStats() {
  if (!confirm('Сбросить счётчики открытий, графики и аналитику? Домены, звёздочки, игнор-лист и настройки сохранятся.')) return;
  await postJson('/api/maintenance/reset_stats');
  document.getElementById('sMsg').className = 'msg ok';
  document.getElementById('sMsg').textContent = 'Счётчики обнулены';
  load();
}
function exportBackup() { window.location = '/api/export' + (getToken() ? '?token=' + encodeURIComponent(getToken()) : ''); }
async function importBackup(inp) {
  const f = inp.files && inp.files[0]; if (!f) return;
  const msg = document.getElementById('sMsg');
  try {
    const text = await f.text();
    const res = await postJson('/api/import', JSON.parse(text));
    if (!res.ok) { msg.className = 'msg'; msg.textContent = res.error || 'Ошибка импорта'; }
    else { msg.className = 'msg ok'; msg.textContent = `Импортировано доменов: ${res.imported}`; load(); }
  } catch (e) {
    msg.className = 'msg'; msg.textContent = 'Файл не является корректным JSON';
  }
  inp.value = '';
}

applyChartState();
applyTabClasses();
load();
if (activeTab === 'logs') loadLogs();
setInterval(load, 3000);
</script>
</body>
</html>"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send(self, code, data, ctype="application/json; charset=utf-8", extra_headers=None):
        body = data.encode("utf-8") if isinstance(data, str) else data
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if ctype.startswith("application/json") or ctype.startswith("text/plain"):
            self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self, max_bytes=65536):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0 or length > max_bytes:
                return None
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            return json.loads(raw)
        except Exception:
            return None

    def _check_sec(self):
        """Host/Origin guard + token auth for /api/*. True = allowed."""
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr.startswith("["):
            h = host_hdr.split("]")[0].strip("[]")
        else:
            h = host_hdr.rsplit(":", 1)[0] if host_hdr.count(":") == 1 else host_hdr
        allowed_hosts = {"localhost", "127.0.0.1", "::1", str(LISTEN_HOST).strip().lower()}
        if h and h not in allowed_hosts:
            log_event("WARN", "api", f"Reject Host={host_hdr} from {self.client_address[0]}")
            self._send(403, '{"ok":false,"error":"bad host"}')
            return False
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            oh = (urlparse(origin).hostname or "").strip("[]")
            if oh and oh not in allowed_hosts:
                log_event("WARN", "api", f"Reject Origin={origin} from {self.client_address[0]}")
                self._send(403, '{"ok":false,"error":"bad origin"}')
                return False
        if AUTH_TOKEN:
            provided = (self.headers.get("X-Auth-Token") or "").strip()
            if not provided:
                provided = (parse_qs(urlparse(self.path).query).get("token", [""])[0] or "").strip()
            if not hmac.compare_digest(provided, AUTH_TOKEN):
                log_event("WARN", "api", f"401 {self.path} from {self.client_address[0]} (bad or missing token)")
                self._send(401, '{"ok":false,"error":"unauthorized"}')
                return False
        return True

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/":
                self._send(200, HTML, "text/html; charset=utf-8")
            elif path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
            elif path == "/api/auth/status":
                self._send(200, json.dumps({"required": bool(AUTH_TOKEN)}))
            elif path.startswith("/api/") and not self._check_sec():
                pass
            elif path == "/api/status":
                with lock:
                    payload = build_status_locked(compact=False)
                self._send(200, json.dumps(payload, ensure_ascii=False))
            elif path == "/api/summary":
                with lock:
                    payload = build_status_locked(compact=True)
                self._send(200, json.dumps(payload, ensure_ascii=False))
            elif path == "/api/logs":
                qs = parse_qs(parsed.query)
                lvl_f = _norm_log_level(qs.get("level", ["ALL"])[0], "ALL") if str(qs.get("level", ["ALL"])[0]).upper() != "ALL" else "ALL"
                cat_f = str(qs.get("cat", ["ALL"])[0] or "ALL").strip().lower()
                q_f = str(qs.get("q", [""])[0] or "").strip().lower()
                limit = clamp_int(qs.get("limit", [250])[0], 10, 500, 250)
                with event_lock:
                    warns = 0
                    errs = 0
                    items = []
                    for ev in event_buf:
                        if ev["lvl"] == "WARN":
                            warns += 1
                        elif ev["lvl"] == "ERROR":
                            errs += 1
                        if len(items) >= limit:
                            continue
                        if lvl_f == "DEBUG" and ev["lvl"] != "DEBUG":
                            continue
                        elif lvl_f == "ERROR" and ev["lvl"] != "ERROR":
                            continue
                        elif lvl_f in ("INFO", "WARN") and LOG_LEVELS.get(ev["lvl"], 20) < LOG_LEVELS[lvl_f]:
                            continue
                        if cat_f != "all" and ev["cat"] != cat_f:
                            continue
                        if q_f and q_f not in ev["msg"].lower() and q_f not in ev["cat"].lower() and q_f not in ev["ts"].lower():
                            continue
                        items.append(ev)
                    total_buf = len(event_buf)
                payload = {
                    "log_file": LOG_FILE,
                    "log_level": current_log_level,
                    "log_size_bytes": get_log_size_bytes(),
                    "warn_count": warns,
                    "err_count": errs,
                    "total_buf": total_buf,
                    "items": items,
                }
                self._send(200, json.dumps(payload, ensure_ascii=False))
            elif path == "/api/logs/download":
                chunks = []
                for i in range(LOG_BACKUPS, -1, -1):
                    p = LOG_FILE if i == 0 else f"{LOG_FILE}.{i}"
                    if os.path.exists(p):
                        try:
                            with open(p, "rb") as f:
                                chunks.append(f.read())
                        except OSError:
                            pass
                fname = f"dns-warmup-{time.strftime('%Y-%m-%d')}.log"
                self._send(
                    200,
                    b"".join(chunks),
                    ctype="text/plain; charset=utf-8",
                    extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                )
            elif path == "/api/export":
                with lock:
                    dom_cnt = len(db)
                    export_obj = {
                        "version": 2,
                        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                        "settings": json.loads(json.dumps(settings)),
                        "ignore_list": list(ignore_list),
                        "domains": {
                            d: {
                                "added": info.get("added", 0),
                                "last_seen": info.get("last_seen", 0),
                                "last_hit_ts": info.get("last_hit_ts", 0),
                                "hits": info.get("hits", 0),
                                "pinned": bool(info.get("pinned", False)),
                                "hide_top": bool(info.get("hide_top", False)),
                                "paused": bool(info.get("paused", False)),
                                "source": info.get("source", "querylog"),
                                "types": list(info.get("types", {"A": {}}).keys()),
                            }
                            for d, info in db.items()
                        },
                    }
                log_event("INFO", "cfg", f"Экспортирован бэкап JSON ({dom_cnt} доменов)")
                fname = f"dns-warmup-backup-{time.strftime('%Y-%m-%d')}.json"
                self._send(
                    200,
                    json.dumps(export_obj, ensure_ascii=False, indent=2),
                    extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                )
            else:
                self._send(404, '{"error":"not found"}')
        except Exception as e:
            log_event("ERROR", "api", f"GET {path}: {e}")
            self._send(500, '{"error":"internal error"}')

    def do_POST(self):
        global dirty, settings, current_log_level
        path = urlparse(self.path).path
        try:
            if path.startswith("/api/") and not self._check_sec():
                return
            data = self._read_json(max_bytes=(1048576 if path == "/api/import" else 65536))
            if not isinstance(data, dict):
                log_event("WARN", "api", f"Отклонён POST {path}: некорректный JSON или превышен размер")
                self._send(400, '{"ok":false,"error":"bad json or payload too large"}')
                return
            if path == "/api/run":
                with lock:
                    already = stats["running"]
                if not already:
                    log_event("INFO", "cfg", "Запущен внеочередной ручной прогрев")
                    threading.Thread(target=run_warmup, kwargs={"force_all": True}, daemon=True).start()
                self._send(200, '{"ok":true}')
            elif path == "/api/pause":
                with lock:
                    stats["paused"] = not stats["paused"]
                    val = stats["paused"]
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", "Глобальный прогрев поставлен на ПАУЗУ" if val else "Глобальный прогрев возобновлён")
                self._send(200, json.dumps({"ok": True, "paused": val}))
            elif path == "/api/capture/toggle":
                with lock:
                    settings["capture_enabled"] = not settings["capture_enabled"]
                    val = settings["capture_enabled"]
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", "Автозахват доменов: ВКЛ" if val else "Автозахват доменов: ВЫКЛ (список заморожен)")
                self._send(200, json.dumps({"ok": True, "capture_enabled": val}))
            elif path == "/api/eco/toggle":
                with lock:
                    settings["eco_mode"] = not settings["eco_mode"]
                    val = settings["eco_mode"]
                    eh = settings["eco_hours"]
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", f"Эко-режим: {'ВКЛ (' + str(eh) + ' ч)' if val else 'ВЫКЛ'}")
                self._send(200, json.dumps({"ok": True, "eco_mode": val}))
            elif path == "/api/types/toggle":
                t = str(data.get("type", "")).strip().upper()
                if t not in ALL_QTYPES:
                    log_event("WARN", "api", f"POST /api/types/toggle: неизвестный тип {t!r}")
                    self._send(400, '{"ok":false,"error":"Неизвестный тип"}')
                    return
                with lock:
                    et = dict(settings["enabled_types"])
                    et[t] = not bool(et.get(t, False))
                    if not any(et.values()):
                        self._send(200, json.dumps({"ok": False, "error": "Нужно оставить включённым хотя бы один тип записи"}, ensure_ascii=False))
                        return
                    settings["enabled_types"] = et
                    new_v = et[t]
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", f"Тип записи {t}: {'ВКЛ' if new_v else 'ВЫКЛ'}")
                self._send(200, json.dumps({"ok": True, "enabled_types": et}))
            elif path == "/api/settings":
                with lock:
                    old_lvl = current_log_level
                    settings = sanitize_settings(data, settings)
                    current_log_level = _norm_log_level(settings.get("log_level", "INFO"))
                    now = int(time.time())
                    prune_quarantine_locked(now, need_slot=False)
                    prune_locked(now, need_slot=False)
                    dirty = True
                    save_all_locked(force=True)
                    out = json.loads(json.dumps(settings))
                log_event("INFO", "cfg", f"Настройки обновлены: лимит={out['max_domains']}, карантин={out['min_hits']}+, TTL={out['min_refresh']}-{out['max_refresh']}с, эко={out['eco_hours']}ч, лог={old_lvl}->{current_log_level}")
                self._send(200, json.dumps({"ok": True, "settings": out}))
            elif path == "/api/logs/level":
                raw_lvl = str(data.get("level", "")).strip().upper()
                if raw_lvl == "WARNING":
                    raw_lvl = "WARN"
                if raw_lvl not in LOG_LEVELS:
                    self._send(400, '{"ok":false,"error":"unknown level"}')
                    return
                with lock:
                    old_lvl = current_log_level
                    settings["log_level"] = raw_lvl
                    current_log_level = raw_lvl
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", f"Уровень журнала изменён: {old_lvl} -> {current_log_level}")
                self._send(200, json.dumps({"ok": True, "log_level": current_log_level}))
            elif path == "/api/logs/clear":
                clear_all_logs()
                log_event("INFO", "cfg", "Журнал событий очищен вручную")
                self._send(200, '{"ok":true}')
            elif path == "/api/domains/add":
                ok, err = touch_domain(data.get("domain", ""), qtype="A", source="manual")
                self._send(200, json.dumps({"ok": ok, "error": err}, ensure_ascii=False))
            elif path == "/api/domains/hide_top":
                d = str(data.get("domain", "")).strip().lower()
                with lock:
                    if d in db:
                        db[d]["hide_top"] = not bool(db[d].get("hide_top", False))
                        val = db[d]["hide_top"]
                        dirty = True
                        save_all_locked(force=True)
                        log_event("INFO", "domain", f"{d}: {'скрыт из топа' if val else 'возвращён в топ'}")
                self._send(200, '{"ok":true}')
            elif path == "/api/domains/pause":
                d = str(data.get("domain", "")).strip().lower()
                with lock:
                    if d in db:
                        db[d]["paused"] = not bool(db[d].get("paused", False))
                        val = db[d]["paused"]
                        dirty = True
                        save_all_locked(force=True)
                        log_event("INFO", "domain", f"{d}: {'поставлен на паузу' if val else 'снят с паузы'}")
                self._send(200, '{"ok":true}')
            elif path == "/api/domains/pin":
                d = str(data.get("domain", "")).strip().lower()
                with lock:
                    if d in db:
                        db[d]["pinned"] = not db[d].get("pinned", False)
                        val = db[d]["pinned"]
                        dirty = True
                        save_all_locked(force=True)
                        log_event("INFO", "domain", f"{d}: {'закреплён ★' if val else 'откреплён ☆'}")
                self._send(200, '{"ok":true}')
            elif path == "/api/domains/del":
                d = str(data.get("domain", "")).strip().lower()
                with lock:
                    if d in db:
                        del db[d]
                        dirty = True
                        save_all_locked(force=True)
                        log_event("INFO", "domain", f"Удалён из базы вручную: {d}")
                self._send(200, '{"ok":true}')
            elif path == "/api/domains/ignore" or path == "/api/ignore/add":
                raw = data.get("domain", data.get("pattern", ""))
                pat = normalize_ignore_item(raw)
                if not pat:
                    self._send(200, json.dumps({"ok": False, "error": "Некорректный домен или шаблон"}, ensure_ascii=False))
                    return
                removed = 0
                with lock:
                    if pat not in ignore_list:
                        ignore_list.append(pat)
                        ignore_list.sort()
                    for d in [k for k in db if is_user_ignored(k, [pat])]:
                        del db[d]
                        removed += 1
                    for d in [k for k in quarantine if is_user_ignored(k, [pat])]:
                        del quarantine[d]
                        removed += 1
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "domain", f"Добавлен в игнор-лист: {pat} (удалено из базы/карантина: {removed})")
                self._send(200, json.dumps({"ok": True, "pattern": pat, "removed": removed}, ensure_ascii=False))
            elif path == "/api/ignore/del":
                pat = normalize_ignore_item(data.get("pattern", ""))
                with lock:
                    if pat in ignore_list:
                        ignore_list.remove(pat)
                        dirty = True
                        save_all_locked(force=True)
                        log_event("INFO", "domain", f"Удалён из игнор-листа: {pat}")
                self._send(200, '{"ok":true}')
            elif path == "/api/quarantine/promote":
                d = valid_domain_static(data.get("domain", ""))
                if not d:
                    self._send(200, json.dumps({"ok": False, "error": "Некорректный домен"}, ensure_ascii=False))
                    return
                with lock:
                    ok, err = touch_domain_locked(d, qtype="A", source="querylog", ts=int(time.time()), force_promote=True)
                    if ok:
                        dirty = True
                        save_all_locked(force=True)
                self._send(200, json.dumps({"ok": ok, "error": err}, ensure_ascii=False))
            elif path == "/api/maintenance/reread_log":
                started = reread_log_async()
                self._send(200, json.dumps({"ok": started}))
            elif path == "/api/maintenance/reset_stats":
                with lock:
                    for info in db.values():
                        info["hits"] = 0
                        for tstate in info.get("types", {}).values():
                            tstate["ms_sum"] = 0
                            tstate["ms_count"] = 0
                    hourly.clear()
                    cid_stats.clear()
                    upstream_stats.clear()
                    slow_domains.clear()
                    elapsed_samples.clear()
                    opt30_ts.clear()
                    stats["auto_added"] = 0
                    stats["evicted_count"] = 0
                    stats["filtered_skipped"] = 0
                    stats["opt30_total"] = 0
                    dirty = True
                    save_all_locked(force=True)
                log_event("INFO", "cfg", "Счётчики, графики и аналитика сброшены вручную")
                self._send(200, '{"ok":true}')
            elif path == "/api/import":
                imported = 0
                with lock:
                    if isinstance(data.get("settings"), dict):
                        settings = sanitize_settings(data["settings"], settings)
                        current_log_level = _norm_log_level(settings.get("log_level", "INFO"))
                    if isinstance(data.get("ignore_list"), list):
                        for x in data["ignore_list"]:
                            nx = normalize_ignore_item(x)
                            if nx and nx not in ignore_list:
                                ignore_list.append(nx)
                        ignore_list.sort()
                    doms = data.get("domains")
                    if isinstance(doms, dict):
                        now = int(time.time())
                        for raw_d, info in doms.items():
                            d = valid_domain_static(raw_d)
                            if not d or is_user_ignored(d, ignore_list) or not isinstance(info, dict):
                                continue
                            tlist = info.get("types", ["A"])
                            if isinstance(tlist, dict):
                                tlist = list(tlist.keys())
                            clean_types = {t: new_type_state() for t in tlist if t in ALL_QTYPES} or {"A": new_type_state()}
                            if d in db:
                                db[d]["pinned"] = bool(info.get("pinned", db[d].get("pinned", False)))
                                db[d]["hide_top"] = bool(info.get("hide_top", db[d].get("hide_top", False)))
                                db[d]["paused"] = bool(info.get("paused", db[d].get("paused", False)))
                                for t, ts_obj in clean_types.items():
                                    db[d]["types"].setdefault(t, ts_obj)
                            else:
                                db[d] = {
                                    "added": int(info.get("added", now) or now),
                                    "last_seen": int(info.get("last_seen", now) or now),
                                    "last_hit_ts": int(info.get("last_hit_ts", now) or now),
                                    "hits": int(info.get("hits", 0) or 0),
                                    "pinned": bool(info.get("pinned", False)),
                                    "hide_top": bool(info.get("hide_top", False)),
                                    "paused": bool(info.get("paused", False)),
                                    "source": str(info.get("source", "manual")),
                                    "types": clean_types,
                                }
                            imported += 1
                    prune_locked(int(time.time()), need_slot=False)
                    dirty = True
                    save_all_locked(force=True)
                    dom_total = len(db)
                log_event("INFO", "cfg", f"Импорт JSON завершён: обработано {imported}, всего в базе {dom_total}")
                self._send(200, json.dumps({"ok": True, "imported": imported}))
            else:
                log_event("WARN", "api", f"Неизвестный POST-маршрут: {path}")
                self._send(404, '{"error":"not found"}')
        except Exception as e:
            log_event("ERROR", "api", f"POST {path}: {e}")
            self._send(500, '{"ok":false,"error":"internal error"}')


class ThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


def shutdown_handler(signum, frame):
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, shutdown_handler)
    signal.signal(signal.SIGINT, shutdown_handler)
    load_events_from_disk()
    load_all()
    log_event(
        "INFO",
        "sys",
        f"Старт DNS Warmup VPS v2 (http://{LISTEN_HOST}:{LISTEN_PORT}, лог: {LOG_FILE}, уровень: {current_log_level}, база: {len(db)}, карантин: {len(quarantine)})",
    )
    if not AUTH_TOKEN:
        log_event("WARN", "sys", "AUTH_TOKEN is empty: panel API is open to any host that can reach the port")
    read_new_querylog(blocking=True)
    threading.Thread(target=querylog_loop, daemon=True).start()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    threading.Thread(target=flusher_loop, daemon=True).start()
    httpd = ThreadedServer((LISTEN_HOST, LISTEN_PORT), Handler)
    try:
        httpd.serve_forever()
    finally:
        log_event("INFO", "sys", "Остановка DNS Warmup VPS v2, сохраняю состояние…")
        stop_event.set()
        with lock:
            save_all_locked(force=True)
        try:
            httpd.server_close()
        except Exception:
            pass
