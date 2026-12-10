#!/usr/bin/env python3
"""lw-server: реєстрація, керування і оновлення плат Light Watcher.

Без зовнішніх залежностей (Python 3.10+). Два окремих слухачі:
  * API для плат   (127.0.0.1:api_port)   - реєстрація, heartbeat, команди, прошивки; панелі там немає
  * Панель         (127.0.0.1:panel_port) - вхід (пароль + TOTP), список плат, команди, прошивки; API плат там немає
Перед ними стоїть Apache/nginx з HTTPS, який проксує кожен домен на свій порт.

Команди:  server.py run | set-admin | show-totp
Налаштування: файл JSON (змінна LW_CONFIG, за замовчуванням /etc/lw-server.json).
"""
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import schedmsg
import stats

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULTS = {
    "data_dir": "/var/lib/lw-server",
    "api_host": "api.light-watcher.pp.ua",
    "panel_host": "lw.zako.pp.ua",
    "api_port": 8701,
    "panel_port": 8702,
    "bind": "127.0.0.1",
    "ip_header": "X-Forwarded-For",     # береться ОСТАННІЙ елемент (його дописує наш проксі)
    "heartbeat_interval": 600,
    "online_after": 1500,                # секунд без heartbeat -> "не в мережі"
    "register_per_hour": 10,             # реєстрацій з однієї адреси за годину
    "panel_ip_allow": [],                # порожній список = без обмеження; інакше лише ці IP/префікси
    "max_firmware_bytes": 4 * 1024 * 1024,
    "insecure_cookies": False,           # True лише для локальних тестів без HTTPS
    "schedule_base": "https://raw.githubusercontent.com/AlexSoft132/outage-data/main/",   # сховище графіків (data/<код>.json), те саме, що в прошивці
    "telegram_bot_token": "",            # токен спільного бота проєкту (лише тут; у панель і логи не потрапляє)
    "remind_before_min": 15,             # за скільки хвилин нагадувати про початок/кінець планового відключення
    "remind_delete_min": 20,             # через скільки хвилин видаляти нагадування з чату
    "schedule_interval": 300,            # як часто сервер перезавантажує графіки, секунд
}

CHIPS = ("c3", "s3", "c6")

# Налаштування, які дозволено міняти віддалено, і перевірка значень (дзеркало перевірок на сторінці плати).
# Токен Telegram, Chat ID, Wi-Fi і паролі ТУТ НЕМАЄ навмисно.
SETTINGS = {
    "schedule_image": re.compile(r"^(changes|weekly|days|none)$"),
    "daily_image": re.compile(r"^(days|weekly|none)$"),
    "schedule_messages": re.compile(r"^(replace|all)$"),
    "schedule_sender": re.compile(r"^(board|server)$"),
    "weekly_report": re.compile(r"^(on|off)$"),
    "wifi_power": re.compile(r"^(8\.5|11|13|15|17|18\.5|20)$"),
    "outage_district": re.compile(r"^[A-Za-z\u0400-\u04FF ,;'-]{0,60}$"),
    "outage_region": re.compile(r"^(?:(?:oe|vn)/[A-Za-z0-9_-]{3,50}|[a-z0-9-]{2,40})$"),
    "outage_group": re.compile(r"^GPV\d{1,2}\.\d$"),
    "telegram_chat_id": re.compile(r"^-?\d{5,18}$"),
    "telegram_group_id": re.compile(r"^(?:-?\d{5,18})?$"),
    "web_username": re.compile(r"^[\x21-\x7e]{1,32}$"),
    "web_port": re.compile(r"^(?:80|(?:102[4-9]|10[3-9]\d|1[1-9]\d\d|[2-9]\d{3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d\d|655[0-2]\d|6553[0-5]))$"),
}
# Секретні налаштування: сервер лише передає їх платі. З heartbeat не читаються, у панелі не показуються,
# після виконання команди значення стирається з бази.
SECRET_SETTINGS = {
    "telegram_token": re.compile(r"^\d{6,}:[A-Za-z0-9_-]{30,64}$"),
    "web_password": re.compile(r"^[\x20-\x7e]{4,64}$"),
    "ap_password": re.compile(r"^[\x20-\x7e]{8,63}$"),
    "ota_password": re.compile(r"^[\x20-\x7e]{4,64}$"),
}
COMMANDS = ("test_telegram", "test_schedule", "test_daily", "restart", "set", "update", "report")

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")
VER_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._-]{0,31}$")


def load_config():
    cfg = dict(DEFAULTS)
    path = os.environ.get("LW_CONFIG", "/etc/lw-server.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            cfg.update(json.load(f))
    return cfg


CFG = load_config()
DB_LOCK = threading.Lock()
_DB = None


def db():
    global _DB
    if _DB is None:
        os.makedirs(CFG["data_dir"], exist_ok=True)
        _DB = sqlite3.connect(os.path.join(CFG["data_dir"], "lw.sqlite"), check_same_thread=False, isolation_level=None)
        _DB.row_factory = sqlite3.Row
        _DB.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS devices(
          id INTEGER PRIMARY KEY, mac TEXT UNIQUE NOT NULL, token_hash TEXT NOT NULL, name TEXT DEFAULT '',
          chip TEXT DEFAULT '', fw TEXT DEFAULT '', created_at INTEGER, last_seen INTEGER DEFAULT 0, last_ip TEXT DEFAULT '',
          power INTEGER, uptime INTEGER, rssi INTEGER, heap INTEGER, settings TEXT DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS commands(
          id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, type TEXT NOT NULL, args TEXT DEFAULT '{}',
          status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0, created_at INTEGER, sent_at INTEGER, acked_at INTEGER, result TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS firmware(
          id INTEGER PRIMARY KEY, chip TEXT NOT NULL, version TEXT NOT NULL, md5 TEXT NOT NULL, size INTEGER, uploaded_at INTEGER, notes TEXT DEFAULT '',
          UNIQUE(chip, version));
        CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS sessions(sid_hash TEXT PRIMARY KEY, csrf TEXT, created_at INTEGER, expires_at INTEGER);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at INTEGER, who TEXT, what TEXT);
        CREATE TABLE IF NOT EXISTS ratelimit(bucket TEXT, at INTEGER);
        CREATE INDEX IF NOT EXISTS rl ON ratelimit(bucket, at);
        CREATE TABLE IF NOT EXISTS tg_tokens(device_id INTEGER PRIMARY KEY, token TEXT UNIQUE NOT NULL, created_at INTEGER);
        CREATE TABLE IF NOT EXISTS tg_links(device_id INTEGER NOT NULL, chat_id INTEGER NOT NULL, kind TEXT, title TEXT DEFAULT '', created_at INTEGER,
          PRIMARY KEY(device_id, chat_id));
        CREATE TABLE IF NOT EXISTS tg_gowners(id INTEGER PRIMARY KEY AUTOINCREMENT, region TEXT NOT NULL, grp TEXT NOT NULL, UNIQUE(region, grp));
        CREATE TABLE IF NOT EXISTS tg_sender(device_id INTEGER PRIMARY KEY, mode TEXT NOT NULL DEFAULT 'board');
        CREATE TABLE IF NOT EXISTS tg_district(device_id INTEGER PRIMARY KEY, district TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS tg_link_district(device_id INTEGER NOT NULL, chat_id INTEGER NOT NULL, district TEXT NOT NULL DEFAULT '', PRIMARY KEY(device_id, chat_id));
        CREATE TABLE IF NOT EXISTS tg_state(device_id INTEGER NOT NULL, chat_id INTEGER NOT NULL, state TEXT DEFAULT '{}', PRIMARY KEY(device_id, chat_id));
        CREATE TABLE IF NOT EXISTS sched_groups(region TEXT NOT NULL, grp TEXT NOT NULL, added_at INTEGER, PRIMARY KEY(region, grp));
        CREATE TABLE IF NOT EXISTS sched_cache(region TEXT NOT NULL, grp TEXT NOT NULL, fetched_at INTEGER, days TEXT DEFAULT '[]', PRIMARY KEY(region, grp));
        CREATE TABLE IF NOT EXISTS power_events(device_id INTEGER NOT NULL, ts INTEGER NOT NULL, power INTEGER NOT NULL, PRIMARY KEY(device_id, ts));
        CREATE TABLE IF NOT EXISTS hb_log(device_id INTEGER NOT NULL, ts INTEGER NOT NULL, uptime INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(device_id, ts));
        CREATE TABLE IF NOT EXISTS sched_snap(region TEXT NOT NULL, grp TEXT NOT NULL, day_ts INTEGER NOT NULL, slots TEXT NOT NULL, seen_at INTEGER,
          PRIMARY KEY(region, grp, day_ts));
        CREATE TABLE IF NOT EXISTS reports(device_id INTEGER NOT NULL, week_start INTEGER NOT NULL, name TEXT NOT NULL, caption TEXT DEFAULT '',
          created_at INTEGER, sent TEXT DEFAULT '{}', PRIMARY KEY(device_id, week_start));
        CREATE TABLE IF NOT EXISTS report_off(device_id INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS sched_regions(region TEXT PRIMARY KEY, checked_at INTEGER, fetched_at INTEGER, ok INTEGER DEFAULT 0,
          error TEXT DEFAULT '', name TEXT DEFAULT '', attention TEXT DEFAULT '', groups TEXT DEFAULT '[]');
        """)
    return _DB


def q(sql, args=(), one=False):
    with DB_LOCK:
        cur = db().execute(sql, args)
        rows = cur.fetchall()
    if one:
        return rows[0] if rows else None
    return rows


def now():
    return int(time.time())


def audit(who, what):
    q("INSERT INTO audit(at, who, what) VALUES(?,?,?)", (now(), who, what[:300]))


def scrub_secrets():
    """Стирає значення секретних налаштувань у виконаних/відхилених/замінених командах."""
    for r in q("SELECT id, args FROM commands WHERE type='set' AND status NOT IN ('pending','sent')"):
        try:
            a = json.loads(r["args"] or "{}")
        except ValueError:
            continue
        if a.get("key") in SECRET_SETTINGS and a.get("value"):
            a["value"] = ""
            q("UPDATE commands SET args=? WHERE id=?", (json.dumps(a), r["id"]))


def rate_hit(bucket, limit, window):
    """True, якщо ліміт ще не вичерпано (і запис додається)."""
    t = now()
    with DB_LOCK:
        c = db()
        c.execute("DELETE FROM ratelimit WHERE at < ?", (t - 86400,))
        n = c.execute("SELECT COUNT(*) FROM ratelimit WHERE bucket=? AND at>=?", (bucket, t - window)).fetchone()[0]
        if n >= limit:
            return False
        c.execute("INSERT INTO ratelimit(bucket, at) VALUES(?,?)", (bucket, t))
    return True


def rate_count(bucket, window):
    return q("SELECT COUNT(*) c FROM ratelimit WHERE bucket=? AND at>=?", (bucket, now() - window), one=True)["c"]


def kv_get(k, default=None):
    r = q("SELECT v FROM kv WHERE k=?", (k,), one=True)
    return r["v"] if r else default


def kv_set(k, v):
    q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))


# ----------------------------------------------------------------------------- паролі і TOTP
def hash_password(password, salt=None, iters=200_000):
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iters)
    return f"pbkdf2${iters}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_password(password, stored):
    try:
        _, iters, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iters))
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except Exception:
        return False


def totp_code(secret_b32, t=None, step=30, digits=6):
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int((t if t is not None else time.time()) // step)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_check(secret_b32, code, t=None):
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return False
    t = t if t is not None else time.time()
    last = int(kv_get("totp_last", "0") or 0)
    for off in (-1, 0, 1):
        ts = t + off * 30
        if hmac.compare_digest(totp_code(secret_b32, ts), code):
            counter = int(ts // 30)
            if counter <= last:          # той самий код двічі не приймаємо
                return False
            kv_set("totp_last", str(counter))
            return True
    return False


# ----------------------------------------------------------------------------- допоміжне
def sha256(s):
    return hashlib.sha256(s.encode()).hexdigest()


def client_ip(handler):
    peer = handler.client_address[0]
    hdr = handler.headers.get(CFG["ip_header"], "")
    if hdr and peer in ("127.0.0.1", "::1"):
        parts = [p.strip() for p in hdr.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return peer


def ip_allowed(ip):
    allow = CFG["panel_ip_allow"]
    if not allow:
        return True
    return any(ip == a or (a.endswith(".") and ip.startswith(a)) for a in allow)


def fw_path(chip, version):
    return os.path.join(CFG["data_dir"], "firmware", chip, version + ".bin")


def device_json(r):
    t = now()
    try:
        settings = json.loads(r["settings"] or "{}")
    except Exception:
        settings = {}
    pend = q("SELECT COUNT(*) c FROM commands WHERE device_id=? AND status IN ('pending','sent')", (r["id"],), one=True)["c"]
    return {
        "id": r["id"], "mac": r["mac"], "name": r["name"], "chip": r["chip"], "fw": r["fw"],
        "last_seen": r["last_seen"], "ago": (t - r["last_seen"]) if r["last_seen"] else None,
        "online": bool(r["last_seen"] and t - r["last_seen"] <= CFG["online_after"]),
        "ip": r["last_ip"], "power": r["power"], "uptime": r["uptime"], "rssi": r["rssi"], "heap": r["heap"],
        "settings": settings, "pending": pend,
    }


def validate_command(ctype, args):
    """Повертає (args_очищені, помилка)."""
    if ctype not in COMMANDS:
        return None, "невідома команда"
    if ctype == "set":
        key, val = args.get("key"), args.get("value")
        rx = SETTINGS.get(key) or SECRET_SETTINGS.get(key)
        if rx is None:
            return None, "це налаштування не можна міняти віддалено"
        if key == "web_port" and val in ("6053", "3232"):
            return None, "недопустиме значення"
        if not isinstance(val, str) or not rx.match(val):
            return None, "недопустиме значення"
        return {"key": key, "value": val}, None
    if ctype == "report":
        url, text = args.get("url"), args.get("text")
        if not (isinstance(url, str) and re.fullmatch(r"https://%s/r/\d+-\d+-[0-9a-f]{20}\.png" % re.escape(CFG["api_host"]), url)
                and isinstance(text, str) and 1 <= len(text) <= 900):
            return None, "некоректні url/text звіту"
        return {"url": url, "text": text}, None
    if ctype == "update":
        chip, ver = args.get("chip"), args.get("version")
        if chip not in CHIPS or not isinstance(ver, str) or not VER_RE.match(ver):
            return None, "некоректні chip/version"
        fw = q("SELECT md5 FROM firmware WHERE chip=? AND version=?", (chip, ver), one=True)
        if not fw:
            return None, "такої прошивки немає"
        return {"chip": chip, "version": ver, "md5": fw["md5"]}, None
    return {}, None


# ----------------------------------------------------------------------------- графіки відключень
# Сервер тримає актуальні графіки для всіх груп, які або вказані на платах, або додані вручну (вкладка «Графіки»).
# Джерело те саме, що й у прошивки: JSON fact.data[доба][GPVx.y][година 1..24].
SCHED_RE_GROUP = SETTINGS["outage_group"]
SCHED_RE_REGION = SETTINGS["outage_region"]
SCHED_STATUS = {"yes": (0, 0), "no": (1, 1), "first": (1, 0), "second": (0, 1), "maybe": (2, 2), "mfirst": (2, 0), "msecond": (0, 2)}
SCHED_SWAP = {"first": "second", "second": "first", "mfirst": "msecond", "msecond": "mfirst"}
SCHED_MAX_MANUAL = 300
SCHED_LOCK = threading.Lock()      # одне оновлення за раз


def sched_url(region):
    if region.startswith("oe/"):
        return "https://raw.githubusercontent.com/yaroslav2901/OE_OUTAGE_DATA/main/data/%s.json" % region[3:]
    if region.startswith("vn/"):
        return "https://raw.githubusercontent.com/vn-progr/gpv-voe-vinnytsia/main/data/%s.json" % region[3:]
    return CFG["schedule_base"].rstrip("/") + "/data/%s.json" % region


def http_get(url, limit=3_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "lw-server"})
    with urllib.request.urlopen(req, timeout=20) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("файл завеликий")
    return data


def sched_slots(hours, swap):
    """48 півгодинних слотів рядком: 0 - світло є, 1 - немає за графіком, 2 - можливо."""
    out = [0] * 48
    for h, st in hours.items():
        try:
            n = int(h)
        except (TypeError, ValueError):
            continue
        if not 1 <= n <= 24 or not isinstance(st, str):
            continue
        if swap:
            st = SCHED_SWAP.get(st, st)
        a, b = SCHED_STATUS.get(st, (0, 0))
        out[(n - 1) * 2], out[(n - 1) * 2 + 1] = a, b
    return "".join(map(str, out))


def sched_load(region):
    """Завантажує файл регіону. Повертає (json, None) або (None, текст помилки)."""
    try:
        d = json.loads(http_get(sched_url(region)))
        data = d["fact"]["data"]
        if not isinstance(data, dict):
            raise ValueError("немає fact.data")
        return d, None
    except Exception as e:
        msg = str(e) or e.__class__.__name__
        return None, msg[:200]


def sched_groups_in(d):
    gs = set()
    for day in d["fact"]["data"].values():
        if isinstance(day, dict):
            gs.update(g for g in day if isinstance(g, str) and SCHED_RE_GROUP.match(g))
    return sorted(gs, key=lambda g: [int(x) for x in re.findall(r"\d+", g)])


def sched_tracked():
    """Усі відстежувані пари (регіон, група): додані вручну + вказані в налаштуваннях плат."""
    out = {(r["region"], r["grp"]) for r in q("SELECT region, grp FROM sched_groups")}
    out |= {(r["region"], r["grp"]) for r in q("SELECT g.region, g.grp FROM tg_gowners g WHERE EXISTS (SELECT 1 FROM tg_links l WHERE l.device_id=-g.id)")}
    for r in q("SELECT settings FROM devices"):
        try:
            st = json.loads(r["settings"] or "{}")
        except ValueError:
            continue
        reg, grp = st.get("outage_region"), st.get("outage_group")
        if isinstance(reg, str) and isinstance(grp, str) and reg != "off" and SCHED_RE_REGION.match(reg) and SCHED_RE_GROUP.match(grp):
            out.add((reg, grp))
    return out


def sched_store(region, d):
    t = now()
    swap = region.startswith("vn/")
    data = d["fact"]["data"]
    avail = sched_groups_in(d)
    for r, g in sched_tracked():
        if r != region:
            continue
        days = []
        for ts, day in data.items():
            if ts.isdigit() and isinstance(day, dict) and isinstance(day.get(g), dict):
                days.append({"ts": int(ts), "slots": sched_slots(day[g], swap)})
        days.sort(key=lambda x: x["ts"])
        for dd in days:
            q("INSERT INTO sched_snap(region, grp, day_ts, slots, seen_at) VALUES(?,?,?,?,?) ON CONFLICT(region, grp, day_ts) "
              "DO UPDATE SET slots=excluded.slots, seen_at=excluded.seen_at", (region, g, dd["ts"], dd["slots"], t))
        if days:
            q("INSERT INTO sched_cache(region, grp, fetched_at, days) VALUES(?,?,?,?) "
              "ON CONFLICT(region, grp) DO UPDATE SET fetched_at=excluded.fetched_at, days=excluded.days", (region, g, t, json.dumps(days, separators=(",", ":"))))
        else:
            q("DELETE FROM sched_cache WHERE region=? AND grp=?", (region, g))
    att = ""
    if isinstance(d.get("attention"), dict):
        att = str(d["attention"].get("text") or "")
    elif isinstance(d.get("emergency"), dict) and d["emergency"].get("active"):
        att = str(d["emergency"].get("summary") or d["emergency"].get("text") or "")
    q("INSERT INTO sched_regions(region, checked_at, fetched_at, ok, error, name, attention, groups) VALUES(?,?,?,1,'',?,?,?) "
      "ON CONFLICT(region) DO UPDATE SET checked_at=excluded.checked_at, fetched_at=excluded.fetched_at, ok=1, error='', "
      "name=excluded.name, attention=excluded.attention, groups=excluded.groups",
      (region, t, t, str(d.get("regionAffiliation") or "")[:80], att[:600], json.dumps(avail)))


def sched_fail(region, err):
    q("INSERT INTO sched_regions(region, checked_at, ok, error) VALUES(?,?,0,?) "
      "ON CONFLICT(region) DO UPDATE SET checked_at=excluded.checked_at, ok=0, error=excluded.error", (region, now(), err))


def sched_gc():
    tr = sched_tracked()
    for r in q("SELECT region, grp FROM sched_cache"):
        if (r["region"], r["grp"]) not in tr:
            q("DELETE FROM sched_cache WHERE region=? AND grp=?", (r["region"], r["grp"]))
    regs = {r for r, _ in tr}
    for r in q("SELECT region FROM sched_regions"):
        if r["region"] not in regs:
            q("DELETE FROM sched_regions WHERE region=?", (r["region"],))


def sched_refresh(only=None):
    """Оновлює графіки всіх відстежуваних регіонів (або одного). Повертає кількість регіонів із помилкою."""
    bad = 0
    with SCHED_LOCK:
        sched_gc()
        regions = sorted({r for r, _ in sched_tracked()})
        for region in regions:
            if only and region != only:
                continue
            d, err = sched_load(region)
            if err:
                sched_fail(region, err)
                bad += 1
            else:
                sched_store(region, d)
    return bad


def sched_loop():
    time.sleep(5)
    while True:
        try:
            sched_refresh()
            tg_dispatch()
        except Exception as e:
            sys.stderr.write("sched_refresh: %r\n" % (e,))
        time.sleep(max(60, int(CFG["schedule_interval"])))


def sched_check_group(region, grp):
    """Завантажує регіон і перевіряє, що в ньому є група. Повертає (дані, помилка); зберігає їх у кеш викликач
    (після того, як група стане відстежуваною)."""
    with SCHED_LOCK:
        data, err = sched_load(region)
        if err:
            sched_fail(region, err)
            return None, "не вдалося завантажити регіон: " + err
        avail = sched_groups_in(data)
        if grp not in avail:
            return None, ("у джерелі для цього регіону немає групи " + grp
                          + (" (є: " + ", ".join(avail[:40]) + ")" if avail else ""))
    return data, None


def sched_list():
    manual = {(r["region"], r["grp"]) for r in q("SELECT region, grp FROM sched_groups")}
    boards, board_chats = {}, {}
    for r in q("SELECT id, settings FROM devices"):
        try:
            st = json.loads(r["settings"] or "{}")
        except ValueError:
            continue
        k = (st.get("outage_region"), st.get("outage_group"))
        boards[k] = boards.get(k, 0) + 1
        board_chats[k] = board_chats.get(k, 0) + q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (r["id"],), one=True)["c"]
    cache = {(r["region"], r["grp"]): r for r in q("SELECT * FROM sched_cache")}
    regs = {r["region"]: r for r in q("SELECT * FROM sched_regions")}
    groups = []
    for reg, grp in sorted(sched_tracked(), key=lambda k: (k[0], [int(x) for x in re.findall(r"\d+", k[1])])):
        c = cache.get((reg, grp))
        groups.append({"region": reg, "group": grp, "manual": (reg, grp) in manual, "boards": boards.get((reg, grp), 0),
                       "owner": gowner_id(reg, grp), "chats": q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (gowner_id(reg, grp),), one=True)["c"],
                       "tg_chats": board_chats.get((reg, grp), 0) + q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (gowner_id(reg, grp),), one=True)["c"],
                       "fetched_at": c["fetched_at"] if c else None, "days": json.loads(c["days"]) if c else []})
    regions = []
    for reg in sorted({g["region"] for g in groups}):
        r = regs.get(reg)
        regions.append({"region": reg, "name": r["name"] if r else "", "ok": bool(r and r["ok"]), "error": r["error"] if r else "",
                        "checked_at": r["checked_at"] if r else None, "fetched_at": r["fetched_at"] if r else None,
                        "attention": r["attention"] if r else ""})
    return {"groups": groups, "regions": regions, "interval": int(CFG["schedule_interval"]),
            "totals": {"boards": q("SELECT COUNT(*) c FROM devices", one=True)["c"], "chats": q("SELECT COUNT(*) c FROM tg_links", one=True)["c"]}}


# ----------------------------------------------------------------------------- спільний бот Telegram
# Людина відкриває посилання t.me/<бот>?start=<токен плати> і натискає Start: чат привʼязується до плати без введення кодів.
TG_MAX_CHATS = 5
TG_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
TG_STATE = {"username": "", "id": None}


class TgError(RuntimeError):
    def __init__(self, msg, code=0):
        super().__init__(msg)
        self.code = code            # HTTP-код Telegram; 0 - немає зв'язку


def tg_call(method, params=None, timeout=35):
    """Виклик Bot API. Токен нікуди не виводиться: у помилках лише їхній тип і опис Telegram."""
    token = CFG.get("telegram_bot_token") or ""
    if not token:
        raise TgError("telegram_bot_token не задано")
    req = urllib.request.Request("https://api.telegram.org/bot%s/%s" % (token, method),
                                 data=json.dumps(params or {}).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.loads(r.read())
    except urllib.error.HTTPError as e:
        desc = ""
        try:
            desc = str(json.loads(e.read()).get("description", ""))[:100]
        except Exception:
            pass
        raise TgError("Telegram %d: %s" % (e.code, desc), e.code) from None
    except Exception as e:
        raise TgError("Telegram: " + e.__class__.__name__) from None
    if not d.get("ok"):
        raise TgError("Telegram: " + str(d.get("description", "помилка"))[:100], int(d.get("error_code") or 400))
    return d["result"]


def gowner_id(region, grp):
    """Власник підписки на групу без плати: від'ємний номер (плати мають додатні)."""
    q("INSERT OR IGNORE INTO tg_gowners(region, grp) VALUES(?,?)", (region, grp))
    return -q("SELECT id FROM tg_gowners WHERE region=? AND grp=?", (region, grp), one=True)["id"]


def owner_exists(oid):
    if oid > 0:
        return q("SELECT 1 FROM devices WHERE id=?", (oid,), one=True) is not None
    return q("SELECT 1 FROM tg_gowners WHERE id=?", (-oid,), one=True) is not None


def owner_label(oid):
    if oid > 0:
        r = q("SELECT name, mac FROM devices WHERE id=?", (oid,), one=True)
        return (r["name"] or r["mac"]) if r else ""
    g = q("SELECT region, grp FROM tg_gowners WHERE id=?", (-oid,), one=True)
    if not g:
        return ""
    rg = q("SELECT name FROM sched_regions WHERE region=?", (g["region"],), one=True)
    return "%s, черга %s" % ((rg["name"] if rg and rg["name"] else g["region"]), g["grp"][3:])


def tg_token_for(device_id):
    r = q("SELECT token FROM tg_tokens WHERE device_id=?", (device_id,), one=True)
    if r:
        return r["token"]
    tok = secrets.token_urlsafe(9)
    q("INSERT INTO tg_tokens(device_id, token, created_at) VALUES(?,?,?)", (device_id, tok, now()))
    return tok


def tg_say(chat_id, text):
    try:
        tg_call("sendMessage", {"chat_id": chat_id, "text": text, "disable_web_page_preview": True})
    except TgError as e:
        sys.stderr.write("tg_say: %s\n" % e)


def tg_handle(msg):
    """Обробляє одне повідомлення, надіслане боту."""
    chat = msg.get("chat") or {}
    chat_id, ctype = chat.get("id"), chat.get("type")
    text = (msg.get("text") or "").strip()
    if not isinstance(chat_id, int):
        return
    # Переслане повідомлення з каналу/групи: показуємо ID того чату (зручно, щоб підключити канал за ID)
    fo = msg.get("forward_origin") if isinstance(msg.get("forward_origin"), dict) else {}
    src = fo.get("chat") if isinstance(fo.get("chat"), dict) else (msg.get("forward_from_chat") if isinstance(msg.get("forward_from_chat"), dict) else None)
    if src and isinstance(src.get("id"), int) and ctype == "private":
        who = str(src.get("title") or src.get("username") or "")[:60]
        return tg_say(chat_id, "ID чату «%s»: %d\nВставте його в панелі у полі «Канал або чат за іменем». Бот має бути адміністратором цього каналу." % (who, src["id"]))
    if ctype == "private" and (msg.get("forward_origin") or msg.get("forward_from") or msg.get("forward_sender_name")) and not text.startswith("/"):
        return tg_say(chat_id, "З цього пересланого повідомлення ID чату дізнатися не можна (автор прихований). Перешліть допис із самого каналу.")
    if not text.startswith("/"):
        return
    parts = text.split(None, 1)
    cmd = parts[0].split("@")[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""
    if cmd == "/id":
        return tg_say(chat_id, "Chat ID цього чату: %d" % chat_id)
    if cmd != "/start":
        return
    if not arg:
        return tg_say(chat_id, "Light Watcher. Щоб підключити плату, відкрийте посилання підключення з панелі або зі сторінки плати.\n"
                               "Chat ID цього чату: %d\nЩоб дізнатися ID каналу, перешліть сюди будь-який допис із нього." % chat_id)
    if not TG_TOKEN_RE.match(arg):
        return tg_say(chat_id, "Некоректне посилання підключення.")
    if not rate_hit("tg-bind:%d" % chat_id, 10, 600):
        return tg_say(chat_id, "Забагато спроб, зачекайте кілька хвилин.")
    tk = q("SELECT device_id FROM tg_tokens WHERE token=?", (arg,), one=True)
    if not tk or not owner_exists(tk["device_id"]):
        return tg_say(chat_id, "Посилання застаріло або недійсне. Візьміть нове в панелі.")
    oid = tk["device_id"]
    limit = TG_MAX_CHATS if oid > 0 else 200
    if q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (oid,), one=True)["c"] >= limit and \
            not q("SELECT 1 FROM tg_links WHERE device_id=? AND chat_id=?", (oid, chat_id), one=True):
        return tg_say(chat_id, "Підключено максимум чатів (%d)." % limit)
    kind = "private" if ctype == "private" else ("channel" if ctype == "channel" else "group")
    title = str(chat.get("title") or chat.get("username") or chat.get("first_name") or "")[:60]
    q("INSERT INTO tg_links(device_id, chat_id, kind, title, created_at) VALUES(?,?,?,?,?) "
      "ON CONFLICT(device_id, chat_id) DO UPDATE SET kind=excluded.kind, title=excluded.title", (oid, chat_id, kind, title, now()))
    if kind == "channel" and isinstance(msg.get("message_id"), int):      # службову команду з каналу прибираємо
        try:
            tg_call("deleteMessage", {"chat_id": chat_id, "message_id": msg["message_id"]})
        except TgError:
            pass
    audit("telegram", f"link {'device' if oid > 0 else 'group'} {oid} chat {kind}")
    tg_say(chat_id, "✅ Підключено: %s. Графіки відключень надходитимуть сюди." % owner_label(oid))


def tg_loop():
    if not CFG.get("telegram_bot_token"):
        return
    offset = 0
    while True:
        try:
            if not TG_STATE["username"]:
                me = tg_call("getMe")
                TG_STATE["username"] = str(me.get("username") or "")
                TG_STATE["id"] = me.get("id")
                sys.stderr.write("Telegram-бот: @%s\n" % TG_STATE["username"])
            for u in tg_call("getUpdates", {"offset": offset, "timeout": 25, "allowed_updates": ["message", "channel_post"]}, timeout=40):
                offset = max(offset, u.get("update_id", 0) + 1)
                m_ = u.get("message") if isinstance(u.get("message"), dict) else u.get("channel_post")
                if isinstance(m_, dict):
                    try:
                        tg_handle(m_)
                    except Exception as e:
                        sys.stderr.write("tg_handle: %s\n" % e.__class__.__name__)
        except Exception as e:
            sys.stderr.write("tg_loop: %s\n" % e)
            time.sleep(10)



# ----------------------------------------------------------------------------- розсилка графіків із сервера
TG_LOCK = threading.Lock()


def tg_send_msg(chat_id, m):
    """Надсилає повідомлення {"img","text","sched"}; повертає message_id."""
    p = {"chat_id": chat_id, "text": m["text"], "parse_mode": "HTML"}
    if m.get("img"):
        p["link_preview_options"] = {"url": m["img"], "show_above_text": True, "prefer_large_media": True}
    r = tg_call("sendMessage", p)
    return int(r.get("message_id", 0)) if isinstance(r, dict) else 0


def tg_sync_sender(device_id, settings_json):
    """Плата сама повідомляє, хто надсилає графіки (змінили на її сторінці): підхоплюємо, якщо з панелі зміна не в дорозі."""
    try:
        rep = json.loads(settings_json or "{}").get("schedule_sender")
    except (ValueError, AttributeError):
        return
    if rep not in ("board", "server") or rep == tg_sender_mode(device_id):
        return
    if q("SELECT 1 FROM commands WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ?",
         (device_id, '%"key": "schedule_sender"%'), one=True):
        return
    q("INSERT INTO tg_sender(device_id, mode) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET mode=excluded.mode", (device_id, rep))
    q("DELETE FROM tg_state WHERE device_id=?", (device_id,))
    audit("board", f"telegram sender device {device_id} {rep}")


def tg_district_get(owner):
    r = q("SELECT district FROM tg_district WHERE device_id=?", (owner,), one=True)
    return r["district"] if r else ""


def tg_sender_mode(device_id):
    r = q("SELECT mode FROM tg_sender WHERE device_id=?", (device_id,), one=True)
    return r["mode"] if r else "board"


def tg_dispatch_link(chat_id, state, days, fetched_at, region, group, cfgs, att_text, t):
    """Обробляє один чат: зміни графіка, оголошення оператора, щоденний графік. Повертає новий стан або None (повторити пізніше)."""
    mid = schedmsg.kyiv_midnight(t)
    image_mode = cfgs.get("schedule_image", "changes")
    daily_image = cfgs.get("daily_image", "days")
    replace = cfgs.get("schedule_messages", "replace") == "replace"
    if state.get("region") != region or state.get("group") != group:
        state = {"region": region, "group": group}
    core = state.get("core") or schedmsg.new_state()
    first = not (core["ts0"] or core["ts1"])
    msgs, ncore = schedmsg.detect_changes(core, t, days, group, region, image_mode, replace, daily_image, fetched_at)
    kinds = ["change"] * len(msgs)
    ah = schedmsg.attention_hash(att_text)
    if "seen_att" not in state:
        state["seen_att"] = ah                    # перший запуск: оголошення лише запамʼятовуємо
    elif ah != state["seen_att"]:
        if att_text and schedmsg.district_match(att_text, cfgs.get("outage_district", "")):
            msgs.append(schedmsg.attention_message(att_text))
            kinds.append("att")
        state["seen_att"] = ah
    if first and (ncore["ts0"] or ncore["ts1"]):
        state["daily_day"] = mid                  # щойно підключили: сьогоднішній щоденний графік не надсилаємо
    elif t >= mid + 300 and state.get("daily_day") != mid:
        if "change" in kinds or t - state.get("last_change_at", 0) < 180:
            state["daily_day"] = mid              # щойно надіслано оновлення: не дублюємо
        else:
            dm = schedmsg.daily_message(t, days, group, region, daily_image, replace, fetched_at)
            if dm:
                msgs.append(dm)
                kinds.append("daily")
                state["daily_day"] = mid
    sent_any = False
    for m, kind in zip(msgs, kinds):
        try:
            new_id = tg_send_msg(chat_id, m)
        except TgError as e:
            if e.code in (0, 429) or e.code >= 500:      # тимчасова помилка
                if not sent_any:
                    return None
                break
            state["last_error"], state["last_error_at"] = str(e), t   # чат недоступний (не натиснуто Start, бота вилучено тощо)
            continue
        sent_any = True
        state["last_ok"] = t
        state.pop("last_error", None)
        if kind == "change":
            state["last_change_at"] = t
        if kind == "att" and new_id:                      # таке саме оголошення оператора (інша хіба що дата): попереднє видаляємо
            key = schedmsg.attention_key(att_text)
            old = state.get("att_mid")
            if old and old != new_id and state.get("att_key") == key:
                try:
                    tg_call("deleteMessage", {"chat_id": chat_id, "message_id": old})
                except TgError:
                    pass
            state["att_mid"], state["att_key"] = new_id, key
        if m["sched"] and new_id:                         # режим заміни: попереднє повідомлення за ту саму добу видаляємо
            old = state.get("mid")
            if old and old != new_id and state.get("mid_day") == mid:
                try:
                    tg_call("deleteMessage", {"chat_id": chat_id, "message_id": old})
                except TgError:
                    pass
            state["mid"], state["mid_day"] = new_id, mid
    state["core"] = ncore
    return state


def tg_server_links():
    """Усі чати, яким сервер надсилає графіки: плати в режимі «сервер» і підписки на групи без плат.
    Елемент: (власник, налаштування, регіон, група, кеш, оголошення, chat_id, power, свіжість_звіту)."""
    t = now()
    for dev in q("SELECT id, settings, power, last_seen FROM devices"):
        tg_sync_sender(dev["id"], dev["settings"])
        if tg_sender_mode(dev["id"]) != "server":
            continue
        try:
            cfgs = json.loads(dev["settings"] or "{}")
        except ValueError:
            continue
        region, group = cfgs.get("outage_region"), cfgs.get("outage_group")
        if not (isinstance(region, str) and isinstance(group, str) and region != "off"
                and SCHED_RE_REGION.match(region) and SCHED_RE_GROUP.match(group)):
            continue
        fresh = bool(dev["last_seen"] and t - dev["last_seen"] <= CFG["online_after"] and dev["power"] in (0, 1))
        links = q("SELECT chat_id FROM tg_links WHERE device_id=?", (dev["id"],))
        c = q("SELECT fetched_at, days FROM sched_cache WHERE region=? AND grp=?", (region, group), one=True)
        if not links or not c:
            continue
        rg = q("SELECT attention FROM sched_regions WHERE region=?", (region,), one=True)
        if "outage_district" not in cfgs:                                  # стара прошивка: район зберігає сервер
            cfgs["outage_district"] = tg_district_get(dev["id"])
        for l in links:
            lc = dict(cfgs)
            ld = q("SELECT district FROM tg_link_district WHERE device_id=? AND chat_id=?", (dev["id"], l["chat_id"]), one=True)
            if ld:
                lc["outage_district"] = ld["district"]
            yield dev["id"], lc, region, group, c, (rg["attention"] if rg else "") or "", l["chat_id"], dev["power"], fresh
    for g in q("SELECT id, region, grp FROM tg_gowners"):
        links = q("SELECT chat_id FROM tg_links WHERE device_id=?", (-g["id"],))
        c = q("SELECT fetched_at, days FROM sched_cache WHERE region=? AND grp=?", (g["region"], g["grp"]), one=True)
        if not links or not c:
            continue
        rg = q("SELECT attention FROM sched_regions WHERE region=?", (g["region"],), one=True)
        for l in links:
            ld = q("SELECT district FROM tg_link_district WHERE device_id=? AND chat_id=?", (-g["id"], l["chat_id"]), one=True)
            yield -g["id"], {"outage_district": ld["district"] if ld else tg_district_get(-g["id"])}, g["region"], g["grp"], c, (rg["attention"] if rg else "") or "", l["chat_id"], None, True


def tg_load_state(device_id, chat_id):
    row = q("SELECT state FROM tg_state WHERE device_id=? AND chat_id=?", (device_id, chat_id), one=True)
    try:
        return json.loads(row["state"]) if row else {}
    except ValueError:
        return {}


def tg_save_state(device_id, chat_id, state):
    q("INSERT INTO tg_state(device_id, chat_id, state) VALUES(?,?,?) "
      "ON CONFLICT(device_id, chat_id) DO UPDATE SET state=excluded.state", (device_id, chat_id, json.dumps(state)))


def tg_dispatch():
    """Для плат з режимом «сервер» надсилає у привʼязані чати зміни графіка та щоденний графік."""
    if not CFG.get("telegram_bot_token"):
        return
    with TG_LOCK:
        t = now()
        for oid, cfgs, region, group, c, att, chat, power, fresh in tg_server_links():
            try:
                ns = tg_dispatch_link(chat, tg_load_state(oid, chat), json.loads(c["days"]), c["fetched_at"], region, group, cfgs, att, t)
            except Exception as e:
                sys.stderr.write("tg_dispatch: %s\n" % e.__class__.__name__)
                continue
            if ns is not None:
                tg_save_state(oid, chat, ns)


def tg_remind():
    """Раз на хвилину: нагадування за N хвилин до початку/кінця планового відключення і видалення старих нагадувань."""
    if not CFG.get("telegram_bot_token"):
        return
    window = int(CFG["remind_before_min"]) * 60
    ttl = int(CFG["remind_delete_min"]) * 60
    with TG_LOCK:
        t = now()
        for oid, cfgs, region, group, c, att, chat, power, fresh in tg_server_links():
            try:
                state = tg_load_state(oid, chat)
                changed = False
                rest = []
                for mid_, at in state.get("del", []):          # видаляємо нагадування, яким вийшов термін
                    if at <= t:
                        try:
                            tg_call("deleteMessage", {"chat_id": chat, "message_id": mid_})
                        except TgError as e:
                            if e.code in (0, 429) or e.code >= 500:
                                rest.append([mid_, at + 60])
                    else:
                        rest.append([mid_, at])
                if rest != state.get("del", []):
                    state["del"] = rest
                    changed = True
                if fresh:          # для групи без плати стан світла невідомий: лише нагадування про початок відключення
                    for kind, ts, m in schedmsg.reminders(t, json.loads(c["days"]), None if power is None else power == 1, window,
                                                          state.get("remind_start", 0), state.get("remind_restore", 0)):
                        key = "remind_start" if kind == "start" else "remind_restore"
                        try:
                            new_id = tg_send_msg(chat, m)
                        except TgError as e:
                            if e.code in (0, 429) or e.code >= 500:
                                continue                           # повторимо за хвилину
                            state["last_error"], state["last_error_at"] = str(e), t
                            state[key] = ts
                            changed = True
                            continue
                        state[key] = ts
                        state["last_ok"] = t
                        state.pop("last_error", None)
                        if new_id:
                            state.setdefault("del", []).append([new_id, t + ttl])
                        changed = True
                if changed:
                    tg_save_state(oid, chat, state)
            except Exception as e:
                sys.stderr.write("tg_remind: %s\n" % e.__class__.__name__)


def tg_remind_loop():
    time.sleep(20)
    while True:
        try:
            tg_remind()
        except Exception as e:
            sys.stderr.write("tg_remind_loop: %s\n" % e.__class__.__name__)
        time.sleep(60)


def tg_owner_region(owner, cfgs):
    if owner > 0:
        return cfgs.get("outage_region", "") if isinstance(cfgs, dict) else ""
    g = q("SELECT region FROM tg_gowners WHERE id=?", (-owner,), one=True)
    return g["region"] if g else ""


def tg_chats_list():
    """Усі підключені чати з підпискою: для вкладки Telegram."""
    regs = {r["region"]: r["name"] for r in q("SELECT region, name FROM sched_regions")}
    out = []
    for l in q("SELECT l.device_id, l.chat_id, l.kind, l.title, l.created_at, s.state FROM tg_links l "
               "LEFT JOIN tg_state s ON s.device_id=l.device_id AND s.chat_id=l.chat_id ORDER BY l.created_at"):
        oid = l["device_id"]
        try:
            st = json.loads(l["state"] or "{}")
        except ValueError:
            st = {}
        region = group = district = ""
        sender = None
        if oid > 0:
            dev = q("SELECT settings FROM devices WHERE id=?", (oid,), one=True)
            if not dev:
                continue
            try:
                cfgs = json.loads(dev["settings"] or "{}")
            except ValueError:
                cfgs = {}
            region, group = cfgs.get("outage_region") or "", cfgs.get("outage_group") or ""
            district = cfgs["outage_district"] if "outage_district" in cfgs else tg_district_get(oid)
            sender = tg_sender_mode(oid)
        else:
            g = q("SELECT region, grp FROM tg_gowners WHERE id=?", (-oid,), one=True)
            if not g:
                continue
            region, group = g["region"], g["grp"]
            district = tg_district_get(oid)
        ld = q("SELECT district FROM tg_link_district WHERE device_id=? AND chat_id=?", (oid, l["chat_id"]), one=True)
        if ld:
            district = ld["district"]
        out.append({"owner": oid, "is_board": oid > 0, "owner_label": owner_label(oid), "chat_id": l["chat_id"], "kind": l["kind"],
                    "title": l["title"], "created_at": l["created_at"], "region": region, "region_name": regs.get(region, region),
                    "group": group, "district": district, "sender": sender,
                    "last_ok": st.get("last_ok"), "last_error": st.get("last_error", "")})
    return {"chats": out, "configured": bool(CFG.get("telegram_bot_token"))}


def tg_info(device_id):
    bot = TG_STATE["username"]
    tok = tg_token_for(device_id)
    chats = []
    for r in q("SELECT l.chat_id, l.kind, l.title, l.created_at, s.state FROM tg_links l "
               "LEFT JOIN tg_state s ON s.device_id=l.device_id AND s.chat_id=l.chat_id WHERE l.device_id=? ORDER BY l.created_at", (device_id,)):
        try:
            st = json.loads(r["state"] or "{}")
        except ValueError:
            st = {}
        chats.append({"chat_id": r["chat_id"], "kind": r["kind"], "title": r["title"], "created_at": r["created_at"],
                      "last_ok": st.get("last_ok"), "last_error": st.get("last_error", "")})
    dev = q("SELECT settings FROM devices WHERE id=?", (device_id,), one=True) if device_id > 0 else None
    try:
        bcfg = json.loads(dev["settings"] or "{}") if dev else {}
    except (ValueError, TypeError):
        bcfg = {}
    board_has = "schedule_sender" in bcfg
    if dev:
        tg_sync_sender(device_id, dev["settings"])
    district = bcfg["outage_district"] if "outage_district" in bcfg else tg_district_get(device_id)
    return {"district": district, "board_has_district": "outage_district" in bcfg, "region": tg_owner_region(device_id, bcfg),
            "configured": bool(CFG.get("telegram_bot_token")), "bot": bot,
            "private_link": "https://t.me/%s?start=%s" % (bot, tok) if bot else "",
            "group_link": "https://t.me/%s?startgroup=%s" % (bot, tok) if bot else "",
            "chats": chats, "sender": tg_sender_mode(device_id) if device_id > 0 else "server", "board_has_sender": board_has,
            "weekly_report": report_pref(device_id, bcfg) if device_id > 0 else "off", "board_has_report": "weekly_report" in bcfg,
            "is_group": device_id < 0, "label": owner_label(device_id)}


# ----------------------------------------------------------------------------- тижневий звіт про світло
# Плата передає події «світло зникло/з'явилось» з точним часом; сервер зберігає їх, журнал сеансів (hb_log) і знімки плану по добах.
# У неділю о 23:30 за Києвом для кожної плати малюється картинка й надсилається в чат: сервером (режим «сервер») або командою платі.
REPORT_AT = 23.5 * 3600          # секунд від київської півночі неділі: «станом на 23:30»
REPORT_WINDOW = 6 * 3600         # скільки після цього моменту ще пробуємо доставити
REPORT_BATCH = 25                # скільки плат обробляти за один прохід (раз на хвилину), щоб не створювати піка
REPORT_KEEP_DAYS = 9
REPORT_MIN_KNOWN = 24 * 3600       # менше доби відомих даних за тиждень (плату щойно підключили): звіт не надсилаємо
EV_KEEP_DAYS = 45


def record_power(dev_id, events, power, uptime, t):
    """Зберігає журнал сеансу й події стану мережі. Нова прошивка присилає events [[ts, power], ...] з точним часом;
    для старої стан, що змінився між сеансами, записується часом сеансу."""
    q("INSERT OR REPLACE INTO hb_log(device_id, ts, uptime) VALUES(?,?,?)", (dev_id, t, uptime))
    new_fw = isinstance(events, list)
    if new_fw:
        for e in events[:32]:
            if (isinstance(e, list) and len(e) == 2 and isinstance(e[0], int) and not isinstance(e[0], bool)
                    and isinstance(e[1], (int, bool)) and int(e[1]) in (0, 1) and t - 9 * 86400 <= e[0] <= t + 120):
                q("INSERT OR IGNORE INTO power_events(device_id, ts, power) VALUES(?,?,?)", (dev_id, e[0], int(e[1])))
    if power is None:
        return
    last = q("SELECT ts, power FROM power_events WHERE device_id=? ORDER BY ts DESC LIMIT 1", (dev_id,), one=True)
    if last is None or last["power"] != power:
        ts = t
        if new_fw and last is not None and 0 < uptime < t - last["ts"]:
            ts = max(last["ts"] + 1, t - uptime)             # плата завантажилась уже зі зміненим станом: рахуємо від старту
        q("INSERT OR IGNORE INTO power_events(device_id, ts, power) VALUES(?,?,?)", (dev_id, ts, power))
    if t % 10 < 2:                                           # зрідка підчищаємо старе
        q("DELETE FROM hb_log WHERE device_id=? AND ts<?", (dev_id, t - REPORT_KEEP_DAYS * 86400))
        q("DELETE FROM power_events WHERE device_id=? AND ts<?", (dev_id, t - EV_KEEP_DAYS * 86400))


def report_dir():
    return os.path.join(CFG["data_dir"], "reports")


def report_secret():
    v = kv_get("report_secret")
    if not v:
        v = secrets.token_hex(16)
        kv_set("report_secret", v)
    return v


def report_name(dev_id, week_start):
    h = hmac.new(report_secret().encode(), ("%d:%d" % (dev_id, week_start)).encode(), hashlib.sha256).hexdigest()[:20]
    return "%d-%d-%s.png" % (dev_id, week_start, h)


def report_url(name):
    return "https://%s/r/%s" % (CFG["api_host"], name)


def week_days(end):
    """Початки київських діб від понеділка тижня, якому належить момент end - 1."""
    import datetime
    mid = schedmsg.kyiv_midnight(end - 1)
    wd = datetime.datetime.utcfromtimestamp(mid + schedmsg.kyiv_offset(mid) + 3600).weekday()
    return [schedmsg.kyiv_midnight(mid - (wd - k) * 86400 + 12 * 3600) for k in range(7)]


def report_plans(settings, days):
    region, group = settings.get("outage_region"), settings.get("outage_group")
    if not (isinstance(region, str) and isinstance(group, str) and region != "off"):
        return {}
    out = {}
    for d0 in days:
        r = q("SELECT slots FROM sched_snap WHERE region=? AND grp=? AND day_ts BETWEEN ? AND ? ORDER BY ABS(day_ts-?) LIMIT 1",
              (region, group, d0 - 6 * 3600, d0 + 6 * 3600, d0), one=True)
        out[d0] = r["slots"] if r else None
    return out


def report_build(dev, end):
    """Розрахунок за тиждень, що закінчується в end. Повертає словник stats.build_week."""
    days = week_days(end)
    t0 = days[0]
    ev = [(r["ts"], r["power"]) for r in q("SELECT ts, power FROM power_events WHERE device_id=? AND ts>? AND ts<=? ORDER BY ts", (dev["id"], t0, end))]
    prev = q("SELECT ts, power FROM power_events WHERE device_id=? AND ts<=? ORDER BY ts DESC LIMIT 1", (dev["id"], t0), one=True)
    if prev:
        ev.insert(0, (prev["ts"], prev["power"]))
    hbs = [(r["ts"], r["uptime"]) for r in q("SELECT ts, uptime FROM hb_log WHERE device_id=? AND ts>=? AND ts<=? ORDER BY ts", (dev["id"], t0 - 86400, end))]
    first = q("SELECT MIN(ts) AS m FROM hb_log WHERE device_id=?", (dev["id"],), one=True)
    first_seen = (first["m"] if first and first["m"] else end) 
    try:
        settings = json.loads(dev["settings"] or "{}")
    except ValueError:
        settings = {}
    return stats.build_week(ev, hbs, first_seen, report_plans(settings, days), days, end)


def report_make(dev, end, name=None, min_known=REPORT_MIN_KNOWN):
    """Малює картинку; повертає (ім'я файла, підпис, результат) або None, якщо даних немає."""
    r = report_build(dev, end)
    if r["tot"]["on"] + r["tot"]["off"] <= max(0, min_known - 1):
        return None
    name = name or report_name(dev["id"], r["start"])
    os.makedirs(report_dir(), exist_ok=True)
    stats.render(r, os.path.join(report_dir(), name), schedmsg.kyiv_offset, (dev["name"] or "").strip()[:40])
    return name, stats.caption(r, schedmsg.kyiv_offset), r


def report_pref(dev_id, settings):
    """Чи надсилати тижневий звіт цій платі: 'on' або 'off'. Пріоритет: ще не виконана зміна з панелі, значення з плати (нова прошивка), позначка на сервері."""
    c = q("SELECT args FROM commands WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ? ORDER BY id DESC LIMIT 1",
          (dev_id, '%"key": "weekly_report"%'), one=True)
    if c:
        try:
            v = json.loads(c["args"]).get("value")
            if v in ("on", "off"):
                return v
        except ValueError:
            pass
    v = settings.get("weekly_report")
    if v in ("on", "off"):
        return v
    return "off" if q("SELECT 1 FROM report_off WHERE device_id=?", (dev_id,), one=True) else "on"


def report_targets(dev):
    """Куди слати: ('server', [chat_id...]) або ('board', [])."""
    try:
        settings = json.loads(dev["settings"] or "{}")
    except ValueError:
        settings = {}
    if tg_sender_mode(dev["id"]) == "server":
        if not CFG.get("telegram_bot_token"):
            return "server", []
        return "server", [l["chat_id"] for l in q("SELECT chat_id FROM tg_links WHERE device_id=?", (dev["id"],))]
    if settings.get("telegram_chat_id") or settings.get("telegram_group_id"):
        return "board", [1]
    return "board", []


def report_deliver(dev, name, caption, sent):
    """Доставка одного звіту. sent - словник уже виконаного (змінюється). Повертає True, якщо все доставлено."""
    mode, chats = report_targets(dev)
    if not chats:
        return True
    url = report_url(name)
    if mode == "server":
        ok = True
        for c in chats:
            if str(c) in sent:
                continue
            try:
                with TG_LOCK:
                    sent[str(c)] = tg_send_msg(c, {"img": url, "text": caption}) or 1
            except TgError as e:
                if e.code in (400, 403):                      # чат недоступний: повторами не виправити
                    sent[str(c)] = 0
                else:
                    ok = False
        return ok
    cid = sent.get("cmd")
    if cid:
        c = q("SELECT status FROM commands WHERE id=?", (cid,), one=True)
        if c and c["status"] == "done":
            return True
        if c and c["status"] in ("pending", "sent"):
            return False
        if sent.get("tries", 0) >= 3:
            return True
    with DB_LOCK:
        cur = db().execute("INSERT INTO commands(device_id, type, args, created_at) VALUES(?,?,?,?)",
                           (dev["id"], "report", json.dumps({"url": url, "text": caption}), now()))
        sent["cmd"] = cur.lastrowid
    sent["tries"] = sent.get("tries", 0) + 1
    return False


def report_tick(t=None):
    """Раз на хвилину: у неділю після 23:30 за Києвом готує й доставляє звіти. Повертає кількість оброблених плат."""
    t = t or now()
    mid = schedmsg.kyiv_midnight(t)
    for back in (0, 1):                                      # після півночі ще дороблюємо звіти минулої неділі
        day0 = schedmsg.kyiv_midnight(mid - back * 86400 + 12 * 3600)
        end = day0 + int(REPORT_AT)
        if week_days(end)[6] != day0 or not end <= t < end + REPORT_WINDOW:
            continue
        done = 0
        for dev in q("SELECT * FROM devices ORDER BY id"):
            if done >= REPORT_BATCH:
                break
            try:
                dset = json.loads(dev["settings"] or "{}")
            except ValueError:
                dset = {}
            if report_pref(dev["id"], dset) == "off":
                continue
            ws = week_days(end)[0]
            row = q("SELECT * FROM reports WHERE device_id=? AND week_start=?", (dev["id"], ws), one=True)
            sent = json.loads(row["sent"]) if row else {}
            if row and sent.get("done"):
                continue
            try:
                if row:
                    name, cap = row["name"], row["caption"]
                else:
                    made = report_make(dev, end)
                    if made is None:
                        q("INSERT OR IGNORE INTO reports(device_id, week_start, name, caption, created_at, sent) VALUES(?,?,?,?,?,?)",
                          (dev["id"], ws, "", "", t, json.dumps({"done": 1, "skip": "немає даних"})))
                        continue
                    name, cap = made[0], made[1]
                    q("INSERT OR REPLACE INTO reports(device_id, week_start, name, caption, created_at, sent) VALUES(?,?,?,?,?,?)",
                      (dev["id"], ws, name, cap, t, "{}"))
                done += 1
                if report_deliver(dev, name, cap, sent):
                    sent["done"] = 1
                q("UPDATE reports SET sent=? WHERE device_id=? AND week_start=?", (json.dumps(sent), dev["id"], ws))
            except Exception as e:
                sys.stderr.write("report_tick: %s\n" % e.__class__.__name__)
        return done
    return 0


def report_gc():
    d = report_dir()
    if not os.path.isdir(d):
        return
    old = now() - REPORT_KEEP_DAYS * 86400
    for f in os.listdir(d):
        fp = os.path.join(d, f)
        try:
            if os.path.getmtime(fp) < old:
                os.unlink(fp)
        except OSError:
            pass
    q("DELETE FROM sched_snap WHERE day_ts<?", (old - 14 * 86400,))
    q("DELETE FROM reports WHERE created_at<?", (old,))


def report_loop():
    time.sleep(40)
    n = 0
    while True:
        try:
            report_tick()
            n += 1
            if n % 360 == 1:
                report_gc()
        except Exception as e:
            sys.stderr.write("report_loop: %s\n" % e.__class__.__name__)
        time.sleep(60)


def cmd_report():
    """server.py report DEVICE_ID [send]: звіт за поточний тиждень до цього моменту; з «send» - ще й надсилає в чат (пробна розсилка)."""
    db()
    if len(sys.argv) < 3 or not sys.argv[2].isdigit():
        sys.exit("server.py report DEVICE_ID [send]")
    dev = q("SELECT * FROM devices WHERE id=?", (int(sys.argv[2]),), one=True)
    if not dev:
        sys.exit("такої плати немає")
    t = now()
    made = report_make(dev, t, min_known=1)
    if made is None:
        sys.exit("за цей тиждень даних від плати ще немає")
    name, cap, r = made
    print("PNG:", os.path.join(report_dir(), name))
    print(cap)
    if len(sys.argv) > 3 and sys.argv[3] == "send":
        sent = {}
        ok = report_deliver(dev, name, cap, sent)
        print("доставка:", "готово" if ok else "у черзі", sent)



# ----------------------------------------------------------------------------- базовий обробник
class Base(BaseHTTPRequestHandler):
    server_version = "lw-server"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.client_address[0], fmt % args))

    def send(self, code, body=b"", ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith("text/") or ctype == "application/json" else ""))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_body(self, limit=65536):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise ValueError("too large")
        return self.rfile.read(n) if n else b""

    def read_json(self, limit=65536):
        raw = self.read_body(limit)
        try:
            d = json.loads(raw or b"{}")
        except Exception:
            raise ValueError("bad json")
        if not isinstance(d, dict):
            raise ValueError("bad json")
        return d

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            pass


# ----------------------------------------------------------------------------- API для плат
class ApiHandler(Base):
    def device_auth(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        tok = auth[7:].strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}", tok):
            return None
        return q("SELECT * FROM devices WHERE token_hash=?", (sha256(tok),), one=True)

    def do_GET(self):
        path = urlparse(self.path).path
        m = re.fullmatch(r"/fw/(c3|s3|c6)/([0-9A-Za-z][0-9A-Za-z._-]{0,31})\.bin", path)
        if m:
            p = fw_path(m.group(1), m.group(2))
            if not os.path.isfile(p):
                return self.send(404, {"error": "not found"})
            with open(p, "rb") as f:
                data = f.read()
            return self.send(200, data, "application/octet-stream")
        m = re.fullmatch(r"/r/(\d+-\d+-[0-9a-f]{20}\.png)", path)
        if m:
            fp = os.path.join(report_dir(), m.group(1))
            if not os.path.isfile(fp):
                return self.send(404, {"error": "not found"})
            with open(fp, "rb") as f:
                data = f.read()
            return self.send(200, data, "image/png")
        if path == "/v1/ping":
            return self.send(200, {"ok": True, "time": now()})
        self.send(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/v1/register":
                return self.register()
            if path == "/v1/heartbeat":
                return self.heartbeat()
            if path == "/v1/ack":
                return self.ack()
        except ValueError:
            return self.send(400, {"error": "bad request"})
        self.send(404, {"error": "not found"})

    def register(self):
        ip = client_ip(self)
        d = self.read_json()
        mac = str(d.get("mac", "")).upper()
        chip = str(d.get("chip", "")).lower()
        if not MAC_RE.match(mac) or chip not in CHIPS:
            return self.send(400, {"error": "mac/chip"})
        if not rate_hit("reg:" + ip, CFG["register_per_hour"], 3600):
            return self.send(429, {"error": "too many registrations"})
        existing = q("SELECT * FROM devices WHERE mac=?", (mac,), one=True)
        if existing:
            return self.send(409, {"error": "already registered"})
        token = secrets.token_urlsafe(32)
        name = re.sub(r"[^\w .-]", "", str(d.get("name", "")))[:40]
        q("INSERT INTO devices(mac, token_hash, name, chip, fw, created_at, last_seen, last_ip) VALUES(?,?,?,?,?,?,?,?)",
          (mac, sha256(token), name, chip, str(d.get("fw", ""))[:40], now(), now(), ip))
        audit("device", f"register {mac} {chip}")
        self.send(200, {"token": token, "interval": CFG["heartbeat_interval"]})

    def heartbeat(self):
        dev = self.device_auth()
        if not dev:
            return self.send(401, {"error": "unauthorized"})
        d = self.read_json()
        settings = {}
        if isinstance(d.get("settings"), dict):
            for k, rx in SETTINGS.items():
                v = d["settings"].get(k)
                if isinstance(v, str) and rx.match(v):
                    settings[k] = v

        def num(k, lo, hi):
            v = d.get(k)
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and lo <= v <= hi else None

        power = d.get("power")
        power = (1 if power else 0) if isinstance(power, bool) else None
        q("UPDATE devices SET last_seen=?, last_ip=?, fw=?, power=?, uptime=?, rssi=?, heap=?, settings=? WHERE id=?",
          (now(), client_ip(self), str(d.get("fw", dev["fw"]))[:40], power, num("uptime", 0, 10 ** 10),
           num("rssi", -150, 0), num("heap", 0, 10 ** 8), json.dumps(settings), dev["id"]))
        try:
            record_power(dev["id"], d.get("events"), power, num("uptime", 0, 10 ** 10) or 0, now())
        except Exception as e:
            sys.stderr.write("record_power: %s\n" % e.__class__.__name__)
        cmds = []
        for r in q("SELECT * FROM commands WHERE device_id=? AND status IN ('pending','sent') ORDER BY id LIMIT 5", (dev["id"],)):
            if r["attempts"] >= 3:
                q("UPDATE commands SET status='failed', result='немає підтвердження' WHERE id=?", (r["id"],))
                scrub_secrets()
                continue
            args = json.loads(r["args"] or "{}")
            item = {"id": r["id"], "type": r["type"]}
            if r["type"] == "set":
                item.update(key=args["key"], value=args["value"])
            elif r["type"] == "report":
                item.update(key=args["url"], value=args["text"])
            elif r["type"] == "update":
                item.update(version=args["version"], md5=args["md5"],
                            url=f"https://{CFG['api_host']}/fw/{args['chip']}/{args['version']}.bin")
            cmds.append(item)
            q("UPDATE commands SET status='sent', attempts=attempts+1, sent_at=? WHERE id=?", (now(), r["id"]))
        resp = {"interval": CFG["heartbeat_interval"], "time": now(), "commands": cmds}
        bot = TG_STATE["username"]
        if bot and CFG.get("telegram_bot_token"):          # плата показує власні посилання для підключення чату до спільного бота
            tok = tg_token_for(dev["id"])
            resp["tg_private"] = "https://t.me/%s?start=%s" % (bot, tok)
            resp["tg_group"] = "https://t.me/%s?startgroup=%s" % (bot, tok)
        self.send(200, resp)

    def ack(self):
        dev = self.device_auth()
        if not dev:
            return self.send(401, {"error": "unauthorized"})
        d = self.read_json()
        cid = d.get("id")
        if not isinstance(cid, int):
            return self.send(400, {"error": "id"})
        res = str(d.get("msg", ""))[:200]
        q("UPDATE commands SET status=?, acked_at=?, result=? WHERE id=? AND device_id=?",
          ("done" if d.get("ok") else "failed", now(), res, cid, dev["id"]))
        scrub_secrets()
        self.send(200, {"ok": True})


# ----------------------------------------------------------------------------- панель
class PanelHandler(Base):
    def session(self):
        ck = self.headers.get("Cookie", "")
        m = re.search(r"(?:^|;\s*)lwsid=([A-Za-z0-9_-]{20,80})", ck)
        if not m:
            return None
        r = q("SELECT * FROM sessions WHERE sid_hash=? AND expires_at>?", (sha256(m.group(1)), now()), one=True)
        return r

    def guard(self):
        if not ip_allowed(client_ip(self)):
            self.send(403, {"error": "forbidden"})
            return False
        return True

    def need_auth(self, post=False):
        s = self.session()
        if not s:
            self.send(401, {"error": "login required"})
            return None
        if post and not hmac.compare_digest(self.headers.get("X-CSRF", ""), s["csrf"]):
            self.send(403, {"error": "csrf"})
            return None
        return s

    def do_GET(self):
        if not self.guard():
            return
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "panel.html"), "rb") as f:
                return self.send(200, f.read(), "text/html", {
                    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
                    "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"})
        if u.path == "/admin/api/me":
            s = self.session()
            return self.send(200, {"auth": bool(s), "csrf": s["csrf"] if s else "",
                                   "api_host": CFG["api_host"], "settings": list(SETTINGS), "chips": list(CHIPS)})
        if u.path == "/admin/api/devices":
            if not self.need_auth():
                return
            return self.send(200, [device_json(r) for r in q("SELECT * FROM devices ORDER BY name, id")])
        if u.path == "/admin/api/firmware":
            if not self.need_auth():
                return
            return self.send(200, [dict(r) for r in q("SELECT chip, version, md5, size, uploaded_at, notes FROM firmware ORDER BY chip, id DESC")])
        if u.path == "/admin/api/commands":
            if not self.need_auth():
                return
            did = parse_qs(u.query).get("device", [""])[0]
            rows = q("SELECT c.*, d.name, d.mac FROM commands c JOIN devices d ON d.id=c.device_id "
                     + ("WHERE c.device_id=? " if did.isdigit() else "") + "ORDER BY c.id DESC LIMIT 50",
                     (int(did),) if did.isdigit() else ())
            out = []
            for r in rows:
                r = dict(r)
                try:
                    a = json.loads(r["args"] or "{}")
                    if a.get("key") in SECRET_SETTINGS:
                        a["value"] = "••••" if a.get("value") else ""
                        r["args"] = json.dumps(a)
                except ValueError:
                    pass
                out.append(r)
            return self.send(200, out)
        if u.path == "/admin/api/audit":
            if not self.need_auth():
                return
            return self.send(200, [dict(r) for r in q("SELECT * FROM audit ORDER BY id DESC LIMIT 100")])
        if u.path == "/admin/api/schedules":
            if not self.need_auth():
                return
            return self.send(200, sched_list())
        if u.path == "/admin/api/telegram/chats":
            if not self.need_auth():
                return
            return self.send(200, tg_chats_list())
        if u.path == "/admin/api/telegram":
            if not self.need_auth():
                return
            did = parse_qs(u.query).get("device", [""])[0]
            if not re.match(r"^-?\d{1,9}$", did) or not owner_exists(int(did)):
                return self.send(404, {"error": "плату не знайдено"})
            return self.send(200, tg_info(int(did)))
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if not self.guard():
            return
        u = urlparse(self.path)
        try:
            if u.path == "/admin/api/login":
                return self.login()
            if u.path == "/admin/api/logout":
                s = self.need_auth(True)
                if s:
                    q("DELETE FROM sessions WHERE sid_hash=?", (s["sid_hash"],))
                    self.send(200, {"ok": True}, headers={"Set-Cookie": self.cookie("", 0)})
                return
            if u.path == "/admin/api/command":
                return self.queue_command()
            if u.path == "/admin/api/device":
                return self.device_edit()
            if u.path == "/admin/api/firmware":
                return self.firmware_upload(u)
            if u.path == "/admin/api/firmware/delete":
                return self.firmware_delete()
            if u.path == "/admin/api/telegram/unlink":
                return self.tg_unlink()
            if u.path == "/admin/api/telegram/addchat":
                return self.tg_addchat()
            if u.path == "/admin/api/telegram/newlink":
                return self.tg_newlink()
            if u.path == "/admin/api/telegram/sender":
                return self.tg_set_sender()
            if u.path == "/admin/api/telegram/report":
                return self.tg_set_report()
            if u.path == "/admin/api/telegram/chat":
                return self.tg_set_chat()
            if u.path == "/admin/api/telegram/subscription":
                return self.tg_subscription()
            if u.path == "/admin/api/telegram/district":
                return self.tg_set_district()
            if u.path == "/admin/api/telegram/test":
                return self.tg_test()
            if u.path == "/admin/api/schedules/add":
                return self.sched_add()
            if u.path == "/admin/api/schedules/delete":
                return self.sched_delete()
            if u.path == "/admin/api/schedules/refresh":
                return self.sched_refresh_now()
        except ValueError:
            return self.send(400, {"error": "bad request"})
        self.send(404, {"error": "not found"})

    def cookie(self, value, age):
        flags = "HttpOnly; SameSite=Strict; Path=/" + ("" if CFG["insecure_cookies"] else "; Secure")
        return f"lwsid={value}; Max-Age={age}; {flags}"

    def login(self):
        ip = client_ip(self)
        if rate_count("login:" + ip, 900) >= 5:
            return self.send(429, {"error": "забагато спроб, зачекайте 15 хвилин"})
        d = self.read_json()
        pw_hash, totp_secret = kv_get("admin_pw"), kv_get("admin_totp")
        ok = bool(pw_hash and totp_secret) and check_password(str(d.get("password", "")), pw_hash)
        ok = ok and totp_check(totp_secret, str(d.get("totp", "")))
        if not ok:
            rate_hit("login:" + ip, 10 ** 6, 900)   # лише додає запис невдалої спроби
            audit("panel", f"login failed {ip}")
            time.sleep(1)
            return self.send(401, {"error": "невірний пароль або код"})
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        q("DELETE FROM sessions WHERE expires_at<?", (now(),))
        q("INSERT INTO sessions(sid_hash, csrf, created_at, expires_at) VALUES(?,?,?,?)", (sha256(sid), csrf, now(), now() + 8 * 3600))
        audit("panel", f"login ok {ip}")
        self.send(200, {"ok": True, "csrf": csrf}, headers={"Set-Cookie": self.cookie(sid, 8 * 3600)})

    def target_ids(self, d):
        if d.get("all") is True:
            return [r["id"] for r in q("SELECT id FROM devices")]
        ids = d.get("devices")
        if not isinstance(ids, list) or not all(isinstance(i, int) for i in ids) or len(ids) > 500:
            raise ValueError("devices")
        return ids

    def queue_command(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        args, err = validate_command(d.get("type"), d.get("args") if isinstance(d.get("args"), dict) else {})
        if err:
            return self.send(400, {"error": err})
        ids = self.target_ids(d)
        n = 0
        for did in ids:
            dev = q("SELECT chip FROM devices WHERE id=?", (did,), one=True)
            if not dev:
                continue
            a = args
            if d["type"] == "update" and dev["chip"] != args["chip"]:
                continue                                  # прошивка іншого чипа не підходить
            if d["type"] == "set":                        # нова команда заміняє непрочитану для того ж налаштування
                q("UPDATE commands SET status='failed', result='замінено новою' WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ?",
                  (did, '%"key": "' + a["key"] + '"%'))
            q("INSERT INTO commands(device_id, type, args, created_at) VALUES(?,?,?,?)", (did, d["type"], json.dumps(a), now()))
            n += 1
        scrub_secrets()
        audit("panel", f"command {d['type']}" + (f" {args['key']}" if d["type"] == "set" else "") + f" x{n}")
        self.send(200, {"queued": n})

    def device_edit(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        did = d.get("id")
        if not isinstance(did, int):
            return self.send(400, {"error": "id"})
        if d.get("action") == "rename":
            name = re.sub(r"[^\w .-]", "", str(d.get("name", "")))[:40]
            q("UPDATE devices SET name=? WHERE id=?", (name, did))
        elif d.get("action") == "forget":
            q("DELETE FROM commands WHERE device_id=?", (did,))
            q("DELETE FROM tg_tokens WHERE device_id=?", (did,))
            q("DELETE FROM tg_sender WHERE device_id=?", (did,))
            q("DELETE FROM tg_state WHERE device_id=?", (did,))
            q("DELETE FROM tg_links WHERE device_id=?", (did,))
            for tb in ("power_events", "hb_log", "reports", "report_off"):
                q("DELETE FROM %s WHERE device_id=?" % tb, (did,))
            q("DELETE FROM devices WHERE id=?", (did,))
            audit("panel", f"forget device {did}")
        else:
            return self.send(400, {"error": "action"})
        self.send(200, {"ok": True})

    def tg_unlink(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        if not isinstance(d.get("device"), int) or not isinstance(d.get("chat_id"), int):
            return self.send(400, {"error": "device/chat_id"})
        q("DELETE FROM tg_links WHERE device_id=? AND chat_id=?", (d["device"], d["chat_id"]))
        q("DELETE FROM tg_state WHERE device_id=? AND chat_id=?", (d["device"], d["chat_id"]))
        q("DELETE FROM tg_link_district WHERE device_id=? AND chat_id=?", (d["device"], d["chat_id"]))
        audit("panel", f"telegram unlink device {d['device']}")
        self.send(200, {"ok": True})

    def tg_newlink(self):
        """Нове посилання підключення: старе перестає працювати."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        if not isinstance(d.get("device"), int) or not owner_exists(d["device"]):
            return self.send(400, {"error": "device"})
        q("DELETE FROM tg_tokens WHERE device_id=?", (d["device"],))
        audit("panel", f"telegram newlink device {d['device']}")
        self.send(200, tg_info(d["device"]))

    def tg_addchat(self):
        """Підключає чат за @іменем або числовим ID (потрібно для каналів): бот має бути адміністратором."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        oid, chat = d.get("device"), str(d.get("chat", "")).strip()
        if not isinstance(oid, int) or not owner_exists(oid):
            return self.send(400, {"error": "device"})
        if not re.match(r"^(@[A-Za-z][A-Za-z0-9_]{3,31}|-?\d{5,18})$", chat):
            return self.send(400, {"error": "вкажіть @імʼя каналу (публічний) або числовий ID (-100…)"})
        if not rate_hit("tg-addchat", 20, 600):
            return self.send(429, {"error": "забагато спроб, зачекайте кілька хвилин"})
        if q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (oid,), one=True)["c"] >= (TG_MAX_CHATS if oid > 0 else 200):
            return self.send(400, {"error": "підключено максимум чатів"})
        try:
            info = tg_call("getChat", {"chat_id": chat})
            if not TG_STATE.get("id"):
                TG_STATE["id"] = tg_call("getMe").get("id")
            mem = tg_call("getChatMember", {"chat_id": info["id"], "user_id": TG_STATE["id"]})
        except TgError as e:
            return self.send(400, {"error": "бот не бачить цей чат: додайте його і зробіть адміністратором (%s)" % e})
        ctype = info.get("type")
        if ctype == "private" or not isinstance(info.get("id"), int):
            return self.send(400, {"error": "для особистого чату використовуйте посилання"})
        if mem.get("status") not in ("administrator", "creator", "member"):
            return self.send(400, {"error": "бот не є учасником цього чату"})
        if ctype == "channel" and (mem.get("status") != "administrator" or mem.get("can_post_messages") is False):
            return self.send(400, {"error": "зробіть бота адміністратором каналу з правом публікувати повідомлення (і видаляти, для режиму заміни)"})
        kind = "channel" if ctype == "channel" else "group"
        title = str(info.get("title") or info.get("username") or "")[:60]
        q("INSERT INTO tg_links(device_id, chat_id, kind, title, created_at) VALUES(?,?,?,?,?) "
          "ON CONFLICT(device_id, chat_id) DO UPDATE SET kind=excluded.kind, title=excluded.title", (oid, info["id"], kind, title, now()))
        audit("panel", f"telegram addchat {oid} {kind}")
        self.send(200, tg_info(oid))

    def tg_set_sender(self):
        """Хто надсилає графіки в Telegram: server (цей сервер) або board (сама плата)."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        did, mode = d.get("device"), d.get("sender")
        if not isinstance(did, int) or did <= 0 or mode not in ("board", "server"):
            return self.send(400, {"error": "device/sender"})
        dev = q("SELECT settings FROM devices WHERE id=?", (did,), one=True)
        if not dev:
            return self.send(404, {"error": "плату не знайдено"})
        if mode == "server" and not CFG.get("telegram_bot_token"):
            return self.send(400, {"error": "токен спільного бота не задано на сервері"})
        q("INSERT INTO tg_sender(device_id, mode) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET mode=excluded.mode", (did, mode))
        q("DELETE FROM tg_state WHERE device_id=?", (did,))          # новий початок: перший графік лише запамʼятовується
        try:
            has = "schedule_sender" in json.loads(dev["settings"] or "{}")
        except ValueError:
            has = False
        if has:                                                        # нова прошивка сама припиняє надсилати графіки
            q("UPDATE commands SET status='failed', result='замінено новою' WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ?",
              (did, '%"key": "schedule_sender"%'))
            q("INSERT INTO commands(device_id, type, args, created_at) VALUES(?,?,?,?)",
              (did, "set", json.dumps({"key": "schedule_sender", "value": mode}), now()))
        audit("panel", f"telegram sender device {did} {mode}")
        self.send(200, tg_info(did))

    def tg_set_report(self):
        """Тижневий звіт про світло: надсилати чи ні. Нова прошивка отримує команду (і плата, і сервер знають однаково), для старої діє позначка на сервері."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        did, val = d.get("device"), d.get("value")
        if not isinstance(did, int) or did <= 0 or val not in ("on", "off"):
            return self.send(400, {"error": "device/value"})
        dev = q("SELECT settings FROM devices WHERE id=?", (did,), one=True)
        if not dev:
            return self.send(404, {"error": "плату не знайдено"})
        if val == "off":
            q("INSERT OR IGNORE INTO report_off(device_id) VALUES(?)", (did,))
        else:
            q("DELETE FROM report_off WHERE device_id=?", (did,))
        try:
            has = "weekly_report" in json.loads(dev["settings"] or "{}")
        except ValueError:
            has = False
        if has:
            q("UPDATE commands SET status='failed', result='замінено новою' WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ?",
              (did, '%"key": "weekly_report"%'))
            q("INSERT INTO commands(device_id, type, args, created_at) VALUES(?,?,?,?)",
              (did, "set", json.dumps({"key": "weekly_report", "value": val}), now()))
        audit("panel", f"weekly report device {did} {val}")
        self.send(200, tg_info(did))

    def tg_set_district(self):
        """Район для оголошень оператора: оголошення про інші райони не надсилаються."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        did, val = d.get("device"), d.get("district")
        if not isinstance(did, int) or did == 0 or not isinstance(val, str):
            return self.send(400, {"error": "device/district"})
        val = " ".join(val.split())
        if not SETTINGS["outage_district"].match(val):
            return self.send(400, {"error": "район: лише літери, до 60 символів"})
        if not owner_exists(did):
            return self.send(404, {"error": "не знайдено"})
        q("INSERT INTO tg_district(device_id, district) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET district=excluded.district", (did, val))
        if did > 0:
            dev = q("SELECT settings FROM devices WHERE id=?", (did,), one=True)
            try:
                has = "outage_district" in json.loads(dev["settings"] or "{}")
            except ValueError:
                has = False
            if has:
                q("UPDATE commands SET status='failed', result='замінено новою' WHERE device_id=? AND type='set' AND status IN ('pending','sent') AND args LIKE ?",
                  (did, '%"key": "outage_district"%'))
                q("INSERT INTO commands(device_id, type, args, created_at) VALUES(?,?,?,?)",
                  (did, "set", json.dumps({"key": "outage_district", "value": val}), now()))
        audit("panel", f"telegram district owner {did}")
        self.send(200, tg_info(did))

    def tg_set_chat(self):
        """Змінює підписку одного чату: група (лише для підписок без плати) і район."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        oid, chat = d.get("device"), d.get("chat_id")
        if not isinstance(oid, int) or not isinstance(chat, int) or \
                not q("SELECT 1 FROM tg_links WHERE device_id=? AND chat_id=?", (oid, chat), one=True):
            return self.send(404, {"error": "чат не знайдено"})
        district = d.get("district")
        if district is not None:
            if not isinstance(district, str):
                return self.send(400, {"error": "район"})
            district = " ".join(district.split())
            if not SETTINGS["outage_district"].match(district):
                return self.send(400, {"error": "район: лише літери, до 60 символів"})
        region, grp = d.get("region"), d.get("group")
        if region is not None or grp is not None:
            if oid > 0:
                return self.send(400, {"error": "групу плати змінюйте в налаштуваннях самої плати"})
            if not (isinstance(region, str) and SCHED_RE_REGION.match(region)) or region == "off":
                return self.send(400, {"error": "некоректний регіон"})
            if not (isinstance(grp, str) and SCHED_RE_GROUP.match(grp)):
                return self.send(400, {"error": "некоректна група (приклад: GPV3.2)"})
            cur = q("SELECT region, grp FROM tg_gowners WHERE id=?", (-oid,), one=True)
            if cur and (cur["region"], cur["grp"]) != (region, grp):
                if not rate_hit("tg-move", 30, 600):
                    return self.send(429, {"error": "забагато змін, зачекайте кілька хвилин"})
                data, err = sched_check_group(region, grp)
                if err:
                    return self.send(400, {"error": err})
                new = gowner_id(region, grp)
                if q("SELECT 1 FROM tg_links WHERE device_id=? AND chat_id=?", (new, chat), one=True):
                    return self.send(400, {"error": "цей чат уже підписаний на цю групу"})
                q("UPDATE tg_links SET device_id=? WHERE device_id=? AND chat_id=?", (new, oid, chat))
                q("DELETE FROM tg_state WHERE device_id=? AND chat_id=?", (oid, chat))       # новий початок: перший графік лише запамʼятовується
                q("UPDATE tg_link_district SET device_id=? WHERE device_id=? AND chat_id=?", (new, oid, chat))
                oid = new
                with SCHED_LOCK:
                    sched_store(region, data)                 # новa група вже відстежується: графік у кеш одразу
                audit("panel", f"telegram chat {chat} moved to {region} {grp}")
        if district is not None:
            q("INSERT INTO tg_link_district(device_id, chat_id, district) VALUES(?,?,?) "
              "ON CONFLICT(device_id, chat_id) DO UPDATE SET district=excluded.district", (oid, chat, district))
            audit("panel", f"telegram chat {chat} district")
        self.send(200, tg_chats_list())

    def tg_subscription(self):
        """Створює підписку на групу без плати і повертає її номер (щоб показати посилання підключення)."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        region, grp = d.get("region"), d.get("group")
        if not (isinstance(region, str) and SCHED_RE_REGION.match(region)) or region == "off":
            return self.send(400, {"error": "некоректний регіон"})
        if not (isinstance(grp, str) and SCHED_RE_GROUP.match(grp)):
            return self.send(400, {"error": "некоректна група (приклад: GPV3.2)"})
        if not rate_hit("sched-add", 30, 600):
            return self.send(429, {"error": "забагато запитів, зачекайте кілька хвилин"})
        data, err = sched_check_group(region, grp)
        if err:
            return self.send(400, {"error": err})
        audit("panel", f"telegram subscription {region} {grp}")
        self.send(200, {"owner": gowner_id(region, grp), "label": owner_label(gowner_id(region, grp))})

    def tg_test(self):
        """Надсилає в чат тестовий графік плати (стан розсилки не змінюється)."""
        if not self.need_auth(True):
            return
        d = self.read_json()
        did, chat = d.get("device"), d.get("chat_id")
        if not isinstance(did, int) or not isinstance(chat, int):
            return self.send(400, {"error": "device/chat_id"})
        if not q("SELECT 1 FROM tg_links WHERE device_id=? AND chat_id=?", (did, chat), one=True):
            return self.send(404, {"error": "чат не підключено"})
        if not rate_hit("tg-test", 20, 600):
            return self.send(429, {"error": "забагато тестів, зачекайте кілька хвилин"})
        if did > 0:
            dev = q("SELECT settings FROM devices WHERE id=?", (did,), one=True)
            try:
                cfgs = json.loads(dev["settings"] or "{}")
            except (ValueError, TypeError):
                cfgs = {}
            region, group = cfgs.get("outage_region"), cfgs.get("outage_group")
        else:
            cfgs = {}
            g = q("SELECT region, grp FROM tg_gowners WHERE id=?", (-did,), one=True)
            region, group = (g["region"], g["grp"]) if g else (None, None)
        c = q("SELECT fetched_at, days FROM sched_cache WHERE region=? AND grp=?", (region, group), one=True)
        if not c:
            return self.send(400, {"error": "для цієї плати ще немає графіка (регіон/черга не задані або не завантажено)"})
        m = schedmsg.test_message(now(), json.loads(c["days"]), group, region, cfgs.get("schedule_image", "changes"), c["fetched_at"])
        if not m:
            return self.send(400, {"error": "у джерелі немає графіка на сьогодні"})
        try:
            tg_send_msg(chat, m)
        except TgError as e:
            return self.send(400, {"error": str(e)})
        self.send(200, {"ok": True})

    def sched_add(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        region, grp = d.get("region"), d.get("group")
        if not (isinstance(region, str) and SCHED_RE_REGION.match(region)) or region == "off":
            return self.send(400, {"error": "некоректний регіон"})
        if not (isinstance(grp, str) and SCHED_RE_GROUP.match(grp)):
            return self.send(400, {"error": "некоректна група (приклад: GPV3.2)"})
        if q("SELECT COUNT(*) c FROM sched_groups", one=True)["c"] >= SCHED_MAX_MANUAL:
            return self.send(400, {"error": "забагато доданих груп"})
        if not rate_hit("sched-add", 30, 600):
            return self.send(429, {"error": "забагато запитів, зачекайте кілька хвилин"})
        data, err = sched_check_group(region, grp)
        if err:
            return self.send(400, {"error": err})
        q("INSERT OR IGNORE INTO sched_groups(region, grp, added_at) VALUES(?,?,?)", (region, grp, now()))
        with SCHED_LOCK:
            sched_store(region, data)
        audit("panel", f"schedule group add {region} {grp}")
        self.send(200, {"ok": True})

    def sched_delete(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        region, grp = d.get("region"), d.get("group")
        if not isinstance(region, str) or not isinstance(grp, str):
            return self.send(400, {"error": "region/group"})
        q("DELETE FROM sched_groups WHERE region=? AND grp=?", (region, grp))
        with SCHED_LOCK:
            sched_gc()
        audit("panel", f"schedule group delete {region} {grp}")
        self.send(200, {"ok": True})

    def sched_refresh_now(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        only = d.get("region") if isinstance(d.get("region"), str) else None
        if not rate_hit("sched-refresh", 30, 600):
            return self.send(429, {"error": "забагато оновлень, зачекайте кілька хвилин"})
        bad = sched_refresh(only)
        self.send(200, {"ok": True, "failed": bad})

    def firmware_upload(self, u):
        if not self.need_auth(True):
            return
        qs = parse_qs(u.query)
        chip, ver = qs.get("chip", [""])[0], qs.get("version", [""])[0]
        notes = qs.get("notes", [""])[0][:200]
        if chip not in CHIPS or not VER_RE.match(ver):
            return self.send(400, {"error": "chip/version"})
        data = self.read_body(CFG["max_firmware_bytes"])
        if len(data) < 100_000 or data[0] != 0xE9:       # образ ESP32 починається з байта 0xE9
            return self.send(400, {"error": "це не схоже на прошивку ESP32 (.bin для OTA)"})
        p = fw_path(chip, ver)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p + ".tmp", "wb") as f:
            f.write(data)
        os.replace(p + ".tmp", p)
        md5 = hashlib.md5(data).hexdigest()
        q("INSERT INTO firmware(chip, version, md5, size, uploaded_at, notes) VALUES(?,?,?,?,?,?) "
          "ON CONFLICT(chip, version) DO UPDATE SET md5=excluded.md5, size=excluded.size, uploaded_at=excluded.uploaded_at, notes=excluded.notes",
          (chip, ver, md5, len(data), now(), notes))
        audit("panel", f"firmware upload {chip} {ver}")
        self.send(200, {"ok": True, "md5": md5, "size": len(data)})

    def firmware_delete(self):
        if not self.need_auth(True):
            return
        d = self.read_json()
        chip, ver = d.get("chip"), d.get("version")
        if chip not in CHIPS or not isinstance(ver, str) or not VER_RE.match(ver):
            return self.send(400, {"error": "chip/version"})
        q("DELETE FROM firmware WHERE chip=? AND version=?", (chip, ver))
        try:
            os.remove(fw_path(chip, ver))
        except FileNotFoundError:
            pass
        audit("panel", f"firmware delete {chip} {ver}")
        self.send(200, {"ok": True})


# ----------------------------------------------------------------------------- запуск
def serve(handler, port):
    srv = ThreadingHTTPServer((CFG["bind"], port), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def cmd_set_admin():
    pw = getpass.getpass("Новий пароль адміністратора (мін. 12 символів): ")
    if len(pw) < 12:
        sys.exit("Пароль закороткий")
    if getpass.getpass("Повторіть пароль: ") != pw:
        sys.exit("Паролі не збігаються")
    kv_set("admin_pw", hash_password(pw))
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    kv_set("admin_totp", secret)
    kv_set("totp_last", "0")
    q("DELETE FROM sessions")
    print("Готово. Додайте в застосунок-автентифікатор (Google Authenticator, Aegis тощо) ключ вручну:")
    print("  ключ:", secret)
    print("  тип: за часом, 6 цифр, 30 с")


def cmd_show_totp():
    s = kv_get("admin_totp")
    print("TOTP-ключ:", s if s else "(не задано)")


def cmd_run():
    db()
    if not kv_get("admin_pw"):
        print("УВАГА: пароль адміністратора не задано (server.py set-admin): вхід у панель неможливий", file=sys.stderr)
    a = serve(ApiHandler, CFG["api_port"])
    p = serve(PanelHandler, CFG["panel_port"])
    threading.Thread(target=sched_loop, daemon=True).start()
    threading.Thread(target=tg_loop, daemon=True).start()
    threading.Thread(target=tg_remind_loop, daemon=True).start()
    threading.Thread(target=report_loop, daemon=True).start()
    print(f"API  http://{CFG['bind']}:{CFG['api_port']}  ({CFG['api_host']})", flush=True)
    print(f"Панель http://{CFG['bind']}:{CFG['panel_port']}  ({CFG['panel_host']})", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        a.shutdown()
        p.shutdown()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    {"run": cmd_run, "set-admin": cmd_set_admin, "show-totp": cmd_show_totp, "report": cmd_report}.get(cmd, lambda: sys.exit(__doc__))()
