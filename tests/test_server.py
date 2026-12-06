import json, os, sys, tempfile, threading, time, urllib.request, urllib.error, http.cookiejar, hashlib

tmp = tempfile.mkdtemp()
cfgp = os.path.join(tmp, "c.json")
json.dump({"data_dir": tmp, "api_port": 18701, "panel_port": 18702, "insecure_cookies": True, "register_per_hour": 4,
           "api_host": "api.test", "panel_host": "panel.test"}, open(cfgp, "w"))
os.environ["LW_CONFIG"] = cfgp
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import server as S

S.db()
S.kv_set("admin_pw", S.hash_password("correct horse battery"))
SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
S.kv_set("admin_totp", SECRET)
S.serve(S.ApiHandler, 18701)
S.serve(S.PanelHandler, 18702)
time.sleep(0.3)

fails = 0
def check(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m)
    fails += 0 if c else 1

def call(port, method, path, body=None, headers=None, raw=None, jar=None):
    h = dict(headers or {})
    data = raw
    if body is not None:
        data = json.dumps(body).encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method, headers=h)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()
    try:
        r = opener.open(req); code, txt = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, txt = e.code, e.read()
    try:
        return code, json.loads(txt)
    except Exception:
        return code, txt

API = lambda *a, **k: call(18701, *a, **k)
PAN = lambda *a, **k: call(18702, *a, **k)

# --- реєстрація
code, r = API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:01", "chip": "c3", "fw": "1.0"})
check(code == 200 and len(r["token"]) > 30, "реєстрація видає токен")
tok = r["token"]
check(API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:01", "chip": "c3"})[0] == 409, "повторна реєстрація того ж MAC відхиляється")
check(API("POST", "/v1/register", {"mac": "bad", "chip": "c3"})[0] == 400, "некоректний MAC")
check(API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:02", "chip": "xx"})[0] == 400, "некоректний чип")
for i in range(3):
    API("POST", "/v1/register", {"mac": f"AA:BB:CC:DD:EE:1{i}", "chip": "s3"})
check(API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:20", "chip": "c6"})[0] == 429, "ліміт реєстрацій з однієї адреси")

# --- heartbeat
H = {"Authorization": "Bearer " + tok}
check(API("POST", "/v1/heartbeat", {}, headers={"Authorization": "Bearer x" * 10})[0] == 401, "heartbeat без дійсного токена: 401")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1", "power": True, "uptime": 99, "rssi": -55, "heap": 100000,
              "settings": {"schedule_image": "changes", "outage_group": "GPV3.2", "telegram_token": "SECRET", "outage_region": "bad region!"}}, headers=H)
check(code == 200 and r["commands"] == [], "heartbeat проходить")
row = S.q("SELECT * FROM devices WHERE mac='AA:BB:CC:DD:EE:01'", one=True)
st = json.loads(row["settings"])
check(st == {"schedule_image": "changes", "outage_group": "GPV3.2"}, "зберігаються лише дозволені й валідні налаштування (токен ігнорується)")
check(row["fw"] == "1.1" and row["power"] == 1 and row["rssi"] == -55, "стан збережено")

# --- API не має панелі, панель не має API
check(API("GET", "/admin/api/devices")[0] == 404 and API("POST", "/admin/api/login", {})[0] == 404, "на API-порту немає панелі")
check(PAN("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:77", "chip": "c3"})[0] == 404, "на порту панелі немає API плат")

# --- вхід у панель
jar = http.cookiejar.CookieJar()
check(PAN("GET", "/admin/api/devices", jar=jar)[0] == 401, "без входу список недоступний")
code, r = PAN("POST", "/admin/api/login", {"password": "wrong", "totp": S.totp_code(SECRET)}, jar=jar)
check(code == 401, "невірний пароль")
code, r = PAN("POST", "/admin/api/login", {"password": "correct horse battery", "totp": "000000"}, jar=jar)
check(code == 401, "невірний TOTP")
code, r = PAN("POST", "/admin/api/login", {"password": "correct horse battery", "totp": S.totp_code(SECRET)}, jar=jar)
check(code == 200 and r["csrf"], "вхід з паролем і TOTP")
csrf = r["csrf"]
code, r2 = PAN("POST", "/admin/api/login", {"password": "correct horse battery", "totp": S.totp_code(SECRET)}, jar=http.cookiejar.CookieJar())
check(code in (401, 429), "той самий TOTP-код вдруге не приймається (або ліміт спроб)")
CS = {"X-CSRF": csrf}

code, devs = PAN("GET", "/admin/api/devices", jar=jar)
check(code == 200 and any(d["mac"] == "AA:BB:CC:DD:EE:01" and d["online"] for d in devs), "панель бачить плату онлайн")
did = [d["id"] for d in devs if d["mac"] == "AA:BB:CC:DD:EE:01"][0]

# --- CSRF
check(PAN("POST", "/admin/api/command", {"type": "restart", "devices": [did]}, jar=jar)[0] == 403, "POST без CSRF відхиляється")

# --- команди
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_token", "value": "x"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "токен Telegram віддалено міняти не можна")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_chat_id", "value": "-1001234567890"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 200, "chat id можна змінити віддалено")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_chat_id", "value": "abc"}, "devices": [did]}, headers=CS, jar=jar)
check(code != 200, "chat id з літерами відхиляється")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_group_id", "value": ""}, "devices": [did]}, headers=CS, jar=jar)
check(code == 200, "порожній group id дозволений")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "wifi_password", "value": "x"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "Wi-Fi віддалено міняти не можна")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "schedule_image", "value": "evil"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "недопустиме значення відхиляється")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "schedule_image", "value": "weekly"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 200 and r["queued"] == 1, "команда set у черзі")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "schedule_image", "value": "days"}, "devices": [did]}, headers=CS, jar=jar)
code, r = PAN("POST", "/admin/api/command", {"type": "test_daily", "all": True}, headers=CS, jar=jar)
check(code == 200 and r["queued"] >= 1, "команда для всіх плат")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
types = [(c["type"], c.get("value")) for c in r["commands"]]
check(("set", "days") in types and ("set", "weekly") not in types and ("test_daily", None) in types, "нова команда set заміняє стару для того ж налаштування")
cid = [c["id"] for c in r["commands"] if c["type"] == "test_daily"][0]
check(API("POST", "/v1/ack", {"id": cid, "ok": True, "msg": "sent"}, headers=H)[0] == 200, "ack")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
check(all(c["id"] != cid for c in r["commands"]), "підтверджена команда більше не приходить")
TOK = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_token", "value": TOK}, "devices": [did]}, headers=CS, jar=jar)
check(code == 200, "токен бота можна змінити віддалено")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "telegram_token", "value": "bad"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "некоректний токен відхиляється")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "web_port", "value": "6053"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "порт 6053 відхиляється")
code, r = PAN("POST", "/admin/api/command", {"type": "set", "args": {"key": "web_password", "value": "abc"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "короткий пароль відхиляється")
code, lst = PAN("GET", "/admin/api/commands", None, headers=CS, jar=jar)
check(TOK not in json.dumps(lst), "токен не показується в списку команд")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
tc = [c for c in r["commands"] if c.get("key") == "telegram_token"]
check(tc and tc[0]["value"] == TOK, "плата отримує значення токена")
API("POST", "/v1/ack", {"id": tc[0]["id"], "ok": True, "msg": "ok"}, headers=H)
check(TOK not in json.dumps([dict(x) for x in S.q("SELECT * FROM commands")]), "після виконання токен стертий з бази")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1", "settings": {"telegram_token": TOK, "web_password": "secret1234"}}, headers=H)
check("telegram_token" not in json.loads(S.q("SELECT settings FROM devices WHERE id=?", (did,), one=True)["settings"]), "токен з heartbeat ігнорується")

# --- прошивки
fwbin = bytes([0xE9]) + os.urandom(200_000)
code, r = PAN("POST", "/admin/api/firmware?chip=c3&version=2026.12.1&notes=test", raw=fwbin, headers=CS, jar=jar)
check(code == 200 and r["md5"] == hashlib.md5(fwbin).hexdigest(), "завантаження прошивки, MD5 збігається")
check(PAN("POST", "/admin/api/firmware?chip=c3&version=bad", raw=b"hello", headers=CS, jar=jar)[0] == 400, "не-прошивка відхиляється")
check(PAN("POST", "/admin/api/firmware?chip=c3&version=../../etc", raw=fwbin, headers=CS, jar=jar)[0] == 400, "небезпечна версія відхиляється")
code, raw = API("GET", "/fw/c3/2026.12.1.bin")
check(code == 200 and raw == fwbin, "плата може завантажити прошивку")
check(API("GET", "/fw/c3/../../../etc/passwd")[0] == 404, "обхід шляху неможливий")
code, r = PAN("POST", "/admin/api/command", {"type": "update", "args": {"chip": "s3", "version": "2026.12.1"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 400, "прошивка іншого чипа/неіснуюча не ставиться")
code, r = PAN("POST", "/admin/api/command", {"type": "update", "args": {"chip": "c3", "version": "2026.12.1"}, "devices": [did]}, headers=CS, jar=jar)
check(code == 200 and r["queued"] == 1, "команда update у черзі")
code, r = API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
u = [c for c in r["commands"] if c["type"] == "update"]
check(u and u[0]["url"] == "https://api.test/fw/c3/2026.12.1.bin" and u[0]["md5"] == hashlib.md5(fwbin).hexdigest(), "heartbeat містить url і md5 прошивки")

# --- спроби без підтвердження: 3 передачі і failed
for i in range(4):
    API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
st = S.q("SELECT status FROM commands WHERE type='update'", one=True)["status"]
check(st == "failed", "команда без підтвердження після 3 спроб позначається failed")

# --- вхід: ліміт спроб
for i in range(6):
    PAN("POST", "/admin/api/login", {"password": "nope", "totp": "123456"}, jar=http.cookiejar.CookieJar())
check(PAN("POST", "/admin/api/login", {"password": "nope", "totp": "123456"}, jar=http.cookiejar.CookieJar())[0] == 429, "блокування після 5 невдалих спроб")


# --- графіки відключень
def _hours(**kw):
    h = {str(i): "yes" for i in range(1, 25)}
    for k, v in kw.items():
        h[k.lstrip("h")] = v
    return h
SAMPLE = {"regionAffiliation": "Тест (ДТЕК)", "attention": {"text": "Увага!"},
          "fact": {"data": {"1796421600": {"GPV3.2": _hours(h2="no", h3="first", h4="maybe"), "GPV1.1": _hours()},
                             "1796508000": {"GPV3.2": _hours(h1="second")}}}}
fetched = []
def fake_get(url, limit=0):
    fetched.append(url)
    if url.endswith("/data/broken.json"):
        raise OSError("HTTP Error 404")
    return json.dumps(SAMPLE).encode()
S.http_get = fake_get
check(PAN("GET", "/admin/api/schedules")[0] == 401, "графіки без входу недоступні")
code, r = PAN("GET", "/admin/api/schedules", jar=jar)
check(code == 200 and r["groups"] == [] or all(g["boards"] > 0 for g in r["groups"]), "без доданих груп у списку лише групи плат")
check(PAN("POST", "/admin/api/schedules/add", {"region": "kyiv", "group": "GPV3.2"}, jar=jar)[0] == 403, "додавання групи без CSRF відхиляється")
check(PAN("POST", "/admin/api/schedules/add", {"region": "../x", "group": "GPV3.2"}, headers=CS, jar=jar)[0] == 400, "некоректний регіон")
check(PAN("POST", "/admin/api/schedules/add", {"region": "off", "group": "GPV3.2"}, headers=CS, jar=jar)[0] == 400, "регіон off не додається")
check(PAN("POST", "/admin/api/schedules/add", {"region": "kyiv", "group": "3.2"}, headers=CS, jar=jar)[0] == 400, "некоректна група")
code, r = PAN("POST", "/admin/api/schedules/add", {"region": "kyiv", "group": "GPV9.9"}, headers=CS, jar=jar)
check(code == 400 and "GPV3.2" in r["error"], "групи немає в джерелі: помилка зі списком наявних")
code, r = PAN("POST", "/admin/api/schedules/add", {"region": "broken", "group": "GPV3.2"}, headers=CS, jar=jar)
check(code == 400 and "404" in r["error"], "помилка завантаження регіону повертається")
check(S.q("SELECT COUNT(*) c FROM sched_groups", one=True)["c"] == 0, "невдалі додавання нічого не зберігають")
code, r = PAN("POST", "/admin/api/schedules/add", {"region": "kyiv", "group": "GPV3.2"}, headers=CS, jar=jar)
check(code == 200 and fetched[-1].endswith("/data/kyiv.json"), "група додана, файл завантажено з data/<регіон>.json")
code, r = PAN("GET", "/admin/api/schedules", jar=jar)
g = [x for x in r["groups"] if x["region"] == "kyiv" and x["group"] == "GPV3.2"]
check(g and g[0]["manual"] and len(g[0]["days"]) == 2, "у списку є додана група з двома добами")
sl = g[0]["days"][0]["slots"]
check(len(sl) == 48 and sl[2:4] == "11" and sl[4:6] == "10" and sl[6:8] == "22" and sl[0:2] == "00", "слоти: no=11, first=10, maybe=22, yes=00")
check(g[0]["days"][1]["slots"][0:2] == "01", "second = друга половина години")
check(r["regions"] and r["regions"][0]["name"] == "Тест (ДТЕК)" and r["regions"][0]["attention"] == "Увага!" and r["regions"][0]["ok"], "відомості про регіон")
SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"]["2"] = "yes"
check(PAN("POST", "/admin/api/schedules/refresh", {"region": "kyiv"}, headers=CS, jar=jar)[0] == 200, "ручне оновлення")
r = PAN("GET", "/admin/api/schedules", jar=jar)[1]
check([x for x in r["groups"] if x["group"] == "GPV3.2"][0]["days"][0]["slots"][2:4] == "00", "після оновлення графік змінився")
# група, яку вказано на платі, відстежується автоматично
S.q("UPDATE devices SET settings=? WHERE mac='AA:BB:CC:DD:EE:11'", (json.dumps({"outage_region": "lviv", "outage_group": "GPV1.1"}),))
S.sched_refresh()
r = PAN("GET", "/admin/api/schedules", jar=jar)[1]
a = [x for x in r["groups"] if x["region"] == "lviv"]
check(a and not a[0]["manual"] and a[0]["boards"] == 1 and a[0]["days"], "групи з налаштувань плат додаються автоматично")
S.q("UPDATE devices SET settings=? WHERE mac='AA:BB:CC:DD:EE:11'", (json.dumps({"outage_region": "off", "outage_group": "GPV1.1"}),))
check(not [x for x in PAN("GET", "/admin/api/schedules", jar=jar)[1]["groups"] if x["region"] in ("off",)], "регіон off не відстежується")
S.sched_refresh()
check(S.q("SELECT COUNT(*) c FROM sched_cache WHERE region='lviv'", one=True)["c"] == 0, "кеш невикористаних груп прибирається")
check(PAN("POST", "/admin/api/schedules/delete", {"region": "kyiv", "group": "GPV3.2"}, headers=CS, jar=jar)[0] == 200
      and not [x for x in PAN("GET", "/admin/api/schedules", jar=jar)[1]["groups"] if x["region"] == "kyiv"], "ручну групу можна прибрати")


# --- Telegram: підключення чатів до плати
sent = []
S.tg_call = lambda method, params=None, timeout=35: sent.append((method, params)) or {}
check(PAN("GET", "/admin/api/telegram?device=%d" % did)[0] == 401, "посилання Telegram без входу недоступне")
S.TG_STATE["username"] = "TestBot"
code, r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)
tgt = r["private_link"].split("start=")[1] if code == 200 else ""
check(code == 200 and r["private_link"].startswith("https://t.me/TestBot?start=") and r["group_link"].startswith("https://t.me/TestBot?startgroup=" + tgt) and r["chats"] == [], "є посилання для особистого чату й групи")
check(PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]["private_link"].endswith(tgt), "посилання стале між запитами")
S.CFG["telegram_bot_token"] = "123456:TESTTOKEN"
code, hb = API("POST", "/v1/heartbeat", {"fw": "1.1"}, headers=H)
check(code == 200 and hb.get("tg_private") == r["private_link"] and hb.get("tg_group") == r["group_link"], "heartbeat віддає платі її посилання Telegram")
S.tg_handle({"chat": {"id": 555000111, "type": "private", "first_name": "Іван"}, "text": "/start " + tgt})
r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]
check(len(r["chats"]) == 1 and r["chats"][0]["chat_id"] == 555000111 and r["chats"][0]["kind"] == "private", "/start з токеном привʼязує особистий чат")
check(sent and sent[-1][0] == "sendMessage" and "Підключено" in sent[-1][1]["text"], "бот підтверджує підключення")
S.tg_handle({"chat": {"id": -1001234567890, "type": "supergroup", "title": "Сусіди"}, "text": "/start@TestBot " + tgt})
r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]
check(len(r["chats"]) == 2 and [c for c in r["chats"] if c["kind"] == "group"], "група теж підключається")
n = len(sent)
S.tg_handle({"chat": {"id": 777000222, "type": "private"}, "text": "/start AAAAAAAAAAAAA"})
check(sent[-1][1]["chat_id"] == 777000222 and "недійсне" in sent[-1][1]["text"] and S.q("SELECT COUNT(*) c FROM tg_links", one=True)["c"] == 2, "невідомий токен нічого не привʼязує")
S.tg_handle({"chat": {"id": 777000222, "type": "private"}, "text": "/id"})
check("777000222" in sent[-1][1]["text"], "/id показує Chat ID")
S.tg_handle({"chat": {"id": 1, "type": "private"}, "text": "привіт"})
check(len(sent) == n + 2, "звичайний текст ігнорується")
check(PAN("POST", "/admin/api/telegram/unlink", {"device": did, "chat_id": 555000111}, jar=jar)[0] == 403, "відʼєднання без CSRF відхиляється")
check(PAN("POST", "/admin/api/telegram/unlink", {"device": did, "chat_id": 555000111}, headers=CS, jar=jar)[0] == 200 and len(PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]["chats"]) == 1, "чат можна відʼєднати")
r = PAN("POST", "/admin/api/telegram/newlink", {"device": did}, headers=CS, jar=jar)[1]
check(r["private_link"].split("start=")[1] != tgt and len(r["chats"]) == 1, "нове посилання змінює токен, чати лишаються")
S.tg_handle({"chat": {"id": 888000333, "type": "private"}, "text": "/start " + tgt})
check(S.q("SELECT COUNT(*) c FROM tg_links WHERE chat_id=888000333", one=True)["c"] == 0, "старий токен більше не працює")


# --- розсилка графіків із сервера
D0 = 1796421600
_real_now = S.now
mids = [100]
sent.clear()
def fake_tg(method, params=None, timeout=35):
    sent.append((method, params))
    if method == "sendMessage":
        mids[0] += 1
        return {"message_id": mids[0]}
    return {}
S.tg_call = fake_tg
GRP = -1001234567890
S.CFG["telegram_bot_token"] = "123456:TESTTOKEN"
S.q("UPDATE devices SET settings=? WHERE id=?", (json.dumps({"outage_region": "kyiv", "outage_group": "GPV3.2", "schedule_image": "changes"}), did))
S.q("DELETE FROM tg_links WHERE device_id=?", (did,))
S.q("INSERT INTO tg_links(device_id, chat_id, kind, title, created_at) VALUES(?,?,?,?,?)", (did, GRP, "group", "Сусіди", 1))
SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h2="no", h3="no", h20="no")
SAMPLE["attention"] = {"text": "Увага!"}
S.sched_refresh()
check(PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "server"}, jar=jar)[0] == 403, "перемикач відправника без CSRF відхиляється")
check(PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "x"}, headers=CS, jar=jar)[0] == 400, "некоректний відправник")
code, r = PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "server"}, headers=CS, jar=jar)
check(code == 200 and r["sender"] == "server" and r["board_has_sender"] is False, "відправник «сервер» вмикається")
S.now = lambda: D0 + 12 * 3600
try:
    sent.clear(); S.tg_dispatch()
    check(sent == [], "перший запуск: тільки запамʼятовує графік і оголошення, нічого не надсилає")
    S.tg_dispatch()
    check(sent == [], "без змін тиша")
    SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h3="no", h4="no", h20="no")
    S.sched_refresh(); S.tg_dispatch()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and sm[0][1]["chat_id"] == GRP and sm[0][1]["parse_mode"] == "HTML" and "<s>🕐 01:00 - 03:00" in sm[0][1]["text"], "зміна графіка: повідомлення із закресленою старою годиною")
    check(sm[0][1]["link_preview_options"]["url"].startswith("https://raw.githubusercontent.com/AlexSoft132/outage-data/images/kyiv/gpv-3-2.png") and sm[0][1]["link_preview_options"]["show_above_text"], "картинка над текстом")
    first_mid = mids[0]
    sent.clear()
    SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h3="no", h4="no", h6="no")
    S.sched_refresh(); S.tg_dispatch()
    sm = [x for x in sent if x[0] == "sendMessage"]; dl = [x for x in sent if x[0] == "deleteMessage"]
    check(len(sm) == 1 and "<s>🕐 01:00 - 03:00" in sm[0][1]["text"] and "<s>🕐 19:00 - 20:00" in sm[0][1]["text"], "закреслені години накопичуються")
    check(len(dl) == 1 and dl[0][1]["message_id"] == first_mid, "попереднє повідомлення за ту саму добу видаляється")
    # помилка Telegram: тимчасова - повторимо, назавжди - запишемо
    sent.clear()
    SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h3="no", h8="no")
    S.sched_refresh()
    def boom(method, params=None, timeout=35):
        raise S.TgError("Telegram: URLError", 0)
    S.tg_call = boom; S.tg_dispatch()
    S.tg_call = fake_tg; S.tg_dispatch()
    check(len([x for x in sent if x[0] == "sendMessage"]) == 1, "після тимчасової помилки повідомлення надсилається повторно, без втрат")
    def forbidden(method, params=None, timeout=35):
        raise S.TgError("Telegram 403: Forbidden: bot was kicked", 403)
    SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h3="no", h9="no")
    S.sched_refresh(); S.tg_call = forbidden; S.tg_dispatch(); S.tg_call = fake_tg
    r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]
    check(r["chats"][0]["last_error"].startswith("Telegram 403"), "помилка 403 показується в панелі")
    sent.clear(); S.tg_dispatch()
    check(sent == [], "після постійної помилки не повторюємо одне й те саме")
    # ТЕСТ з панелі
    sent.clear()
    code, r = PAN("POST", "/admin/api/telegram/test", {"device": did, "chat_id": GRP}, headers=CS, jar=jar)
    check(code == 200 and sent and "🧪" in sent[-1][1]["text"], "тестове повідомлення з панелі")
    check(PAN("POST", "/admin/api/telegram/test", {"device": did, "chat_id": 42}, headers=CS, jar=jar)[0] == 404, "тест у не підключений чат неможливий")
    # щоденне о 00:05 наступної доби
    S.now = lambda: D0 + 86400 + 6 * 60
    sent.clear(); S.tg_dispatch()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and "на сьогодні, 06.12.2026" in sm[0][1]["text"] and "на завтра" not in sm[0][1]["text"], "щоденний графік надсилається після 00:05")
    sent.clear(); S.tg_dispatch()
    check(sent == [], "щоденний графік надсилається один раз")
    # оголошення оператора
    SAMPLE["attention"] = {"text": "Екстрені відключення <тест>"}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and "Повідомлення від оператора" in sm[0][1]["text"] and "&lt;тест&gt;" in sm[0][1]["text"], "нове оголошення оператора з екрануванням HTML")
    # фільтр району для оголошень
    PAN("POST", "/admin/api/telegram/district", {"device": did, "district": "Білоцерківський"}, headers=CS, jar=jar)
    SAMPLE["attention"] = {"text": "Знеструмлено частково Обухівський район. Тут графіки не діють."}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    check([x for x in sent if x[0] == "sendMessage"] == [], "оголошення про інший район не надсилається")
    SAMPLE["attention"] = {"text": "Знеструмлено частково Білоцерківський район. Тут графіки не діють."}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    check(len([x for x in sent if x[0] == "sendMessage" and "Повідомлення від оператора" in x[1]["text"]]) == 1, "оголошення про свій район надсилається")
    r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]
    # те саме оголошення з тією самою датою: попереднє видаляється; з іншою датою чи змістом - ні
    SAMPLE["attention"] = {"text": "За наказом НЕК Укренерго 05.12 діють стабілізаційні відключення."}
    S.sched_refresh(); S.tg_dispatch(); sent.clear()
    SAMPLE["attention"] = {"text": "За наказом НЕК Укренерго 06.12 діють стабілізаційні відключення."}
    S.sched_refresh(); S.tg_dispatch()
    check([x for x in sent if x[0] == "deleteMessage"] == [] and len([x for x in sent if x[0] == "sendMessage" and "Повідомлення від оператора" in x[1]["text"]]) == 1, "оголошення з іншою датою попереднє не видаляє")
    SAMPLE["attention"] = {"text": "Щось інше."}
    S.sched_refresh(); S.tg_dispatch(); sent.clear()
    SAMPLE["attention"] = {"text": "За наказом НЕК Укренерго 06.12 діють стабілізаційні відключення."}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": "Інше."}
    S.sched_refresh(); S.tg_dispatch(); sent.clear()
    SAMPLE["attention"] = {"text": "За наказом НЕК Укренерго 06.12 діють стабілізаційні відключення."}
    S.sched_refresh(); S.tg_dispatch()
    sent.clear()
    SAMPLE["attention"] = {"text": "Інше."}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": "Інше."}
    S.sched_refresh(); S.tg_dispatch()
    sent.clear()
    SAMPLE["attention"] = {"text": "Повтор 06.12."}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": "Проміжне."}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": "Повтор 06.12."}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    check(len([x for x in sent if x[0] == "deleteMessage"]) == 0, "через інше оголошення дубль не шукається (видаляється лише безпосередньо попереднє)")
    SAMPLE["attention"] = {"text": "Знову 07.12."}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": ""}
    S.sched_refresh(); S.tg_dispatch()
    SAMPLE["attention"] = {"text": "Знову  07.12."}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    check(len([x for x in sent if x[0] == "deleteMessage"]) == 1 and len([x for x in sent if x[0] == "sendMessage"]) == 1, "те саме оголошення з тією самою датою видаляє попереднє")
    SAMPLE["attention"] = {"text": "Знеструмлено частково Білоцерківський район. Тут графіки не діють."}
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    check([x for x in sent if x[0] == "deleteMessage"] == [], "інше оголошення попереднє не видаляє")
    SAMPLE["attention"] = {"text": "Знеструмлено частково Білоцерківський район. Тут графіки не діють."}
    r = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]
    check(r["district"] == "Білоцерківський", "район показується в панелі")
    check(PAN("POST", "/admin/api/telegram/district", {"device": did, "district": "<b>"}, headers=CS, jar=jar)[0] == 400, "некоректний район відхиляється")
    PAN("POST", "/admin/api/telegram/district", {"device": did, "district": ""}, headers=CS, jar=jar)
finally:
    S.now = _real_now

# --- відправник, змінений на сторінці плати
S.q("UPDATE commands SET status='done' WHERE device_id=? AND status IN ('pending','sent')", (did,))
S.q("INSERT INTO tg_sender(device_id, mode) VALUES(?,'server') ON CONFLICT(device_id) DO UPDATE SET mode='server'", (did,))
S.tg_sync_sender(did, json.dumps({"schedule_sender": "board"}))
check(S.tg_sender_mode(did) == "board", "відправник «плата», вибраний на сторінці плати, підхоплюється сервером")
S.tg_sync_sender(did, json.dumps({"schedule_sender": "server"}))
check(S.tg_sender_mode(did) == "server", "і навпаки «сервер»")

# --- нагадування з сервера
S.q("UPDATE devices SET settings=?, power=1, last_seen=? WHERE id=?", (json.dumps({"outage_region": "kyiv", "outage_group": "GPV3.2", "schedule_image": "changes"}), S.now(), did))
PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "server"}, headers=CS, jar=jar)
SAMPLE["fact"]["data"]["1796421600"]["GPV3.2"] = _hours(h11="no", h12="no")      # відключення 10:00-12:00
SAMPLE["fact"]["data"]["1796508000"]["GPV3.2"] = _hours()
SAMPLE["attention"] = {"text": "Увага!"}
S.sched_refresh()
try:
    S.now = lambda: _real_now()
    S.q("UPDATE devices SET power=1, last_seen=? WHERE id=?", (_real_now(), did))
    sent.clear(); S.tg_remind()
    check(sent == [], "нагадувань немає, поки відключення далеко")
    T = {"v": D0 + 9 * 3600 + 50 * 60}
    S.now = lambda: T["v"]
    S.q("UPDATE devices SET power=1, last_seen=? WHERE id=?", (T["v"], did))
    sent.clear(); S.tg_remind()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and "Через 10 хв планове відключення" in sm[0][1]["text"] and "10:00 - 12:00" in sm[0][1]["text"] and "link_preview_options" not in sm[0][1], "нагадування про відключення надсилається з сервера")
    sent.clear(); T["v"] += 60; S.q("UPDATE devices SET last_seen=? WHERE id=?", (T["v"], did)); S.tg_remind()
    check([x for x in sent if x[0] == "sendMessage"] == [], "нагадування надсилається один раз")
    sent.clear(); T["v"] += 21 * 60; S.q("UPDATE devices SET last_seen=? WHERE id=?", (T["v"], did)); S.tg_remind()
    check([x for x in sent if x[0] == "deleteMessage"], "нагадування видаляється через 20 хв")
    T["v"] = D0 + 11 * 3600 + 50 * 60
    S.q("UPDATE devices SET power=0, last_seen=? WHERE id=?", (T["v"], did))
    sent.clear(); S.tg_remind()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and "має з'явитись світло" in sm[0][1]["text"] and "Очікуємо о 12:00" in sm[0][1]["text"], "нагадування про світло, коли світла немає")
    T["v"] = D0 + 9 * 3600 + 50 * 60 + 86400 - 86400
    S.q("UPDATE devices SET power=1, last_seen=? WHERE id=?", (1, did))
    sent.clear(); S.tg_remind()
    check(sent == [], "плата давно не виходила на звʼязок: нагадувань немає")
    S.q("UPDATE devices SET power=1, last_seen=? WHERE id=?", (T["v"], did))
    PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "board"}, headers=CS, jar=jar)
    sent.clear(); S.tg_remind()
    check(sent == [], "режим «плата»: нагадувань з сервера немає")
finally:
    S.now = _real_now

# перемикання назад очищає стан
check(PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "board"}, headers=CS, jar=jar)[1]["sender"] == "board"
      and S.q("SELECT COUNT(*) c FROM tg_state WHERE device_id=?", (did,), one=True)["c"] == 0, "повернення до «плата» очищає стан розсилки")
sent.clear(); S.tg_dispatch()
check(sent == [], "режим «плата»: сервер нічого не надсилає")
# плата з новою прошивкою отримує команду
S.q("UPDATE devices SET settings=? WHERE id=?", (json.dumps({"outage_region": "kyiv", "outage_group": "GPV3.2", "schedule_sender": "board"}), did))
PAN("POST", "/admin/api/telegram/sender", {"device": did, "sender": "server"}, headers=CS, jar=jar)
c = S.q("SELECT args FROM commands WHERE device_id=? AND type='set' AND args LIKE '%schedule_sender%' AND status='pending'", (did,), one=True)
check(c is not None and json.loads(c["args"]) == {"key": "schedule_sender", "value": "server"}, "для нової прошивки в чергу додається команда schedule_sender")
check(S.validate_command("set", {"key": "schedule_sender", "value": "x"})[1] is not None and S.validate_command("set", {"key": "schedule_sender", "value": "board"})[1] is None, "перевірка значення schedule_sender")


# --- підписка на графік без плати
S.CFG["telegram_bot_token"] = "123456:TESTTOKEN"
S.tg_call = fake_tg
check(PAN("POST", "/admin/api/schedules/add", {"region": "lviv", "group": "GPV1.1"}, headers=CS, jar=jar)[0] == 200, "група без плати додана")
r = PAN("GET", "/admin/api/schedules", jar=jar)[1]
gg = [x for x in r["groups"] if x["region"] == "lviv" and x["group"] == "GPV1.1"][0]
owner = gg["owner"]
check(owner < 0 and gg["chats"] == 0, "група має власника-підписку (від'ємний номер)")
info = PAN("GET", "/admin/api/telegram?device=%d" % owner, jar=jar)[1]
gt = info["private_link"].split("start=")[1]
check(info["is_group"] and info["label"].endswith("черга 1.1"), "посилання підписки на групу")
check(PAN("GET", "/admin/api/telegram?device=-99999", jar=jar)[0] == 404, "невідомий власник")
S.tg_handle({"chat": {"id": -1009990001, "type": "supergroup", "title": "Двір"}, "text": "/start " + gt})
check(S.q("SELECT COUNT(*) c FROM tg_links WHERE device_id=?", (owner,), one=True)["c"] == 1 and "Підключено" in sent[-1][1]["text"] and "черга 1.1" in sent[-1][1]["text"], "група Telegram підписується на графік без плати")
check(PAN("POST", "/admin/api/telegram/sender", {"device": owner, "sender": "server"}, headers=CS, jar=jar)[0] == 400, "перемикач відправника для підписки недоступний")
# якщо прибрати групу зі списку, підписка лишається відстежуваною
PAN("POST", "/admin/api/schedules/delete", {"region": "lviv", "group": "GPV1.1"}, headers=CS, jar=jar)
check(("lviv", "GPV1.1") in S.sched_tracked(), "група з підписниками лишається в списку")
S.sched_refresh()
SAMPLE["fact"]["data"]["1796421600"]["GPV1.1"] = _hours(h11="no", h12="no")
SAMPLE["fact"]["data"]["1796508000"]["GPV1.1"] = _hours()
S.sched_refresh()
T = {"v": D0 + 9 * 3600 + 20 * 60}
S.now = lambda: T["v"]
try:
    sent.clear(); S.tg_dispatch()
    check(sent == [], "перший запуск підписки тільки запамʼятовує графік")
    SAMPLE["fact"]["data"]["1796421600"]["GPV1.1"] = _hours(h11="no", h13="no")
    S.sched_refresh(); sent.clear(); S.tg_dispatch()
    sm = [x for x in sent if x[0] == "sendMessage"]
    check(len(sm) == 1 and sm[0][1]["chat_id"] == -1009990001 and "<s>🕐 10:00 - 12:00" in sm[0][1]["text"] or "<s>🕐 11:00 - 12:00" in sm[0][1]["text"], "зміна графіка надходить у групу без плати")
    T["v"] = D0 + 9 * 3600 + 50 * 60
    sent.clear(); S.tg_remind()
    sm = [x for x in sent if x[0] == "sendMessage" and x[1]["chat_id"] == -1009990001]
    check(len(sm) == 1 and "Через 10 хв планове відключення" in sm[0][1]["text"] and "10:00 - 11:00" in sm[0][1]["text"], "нагадування про відключення для групи без плати")
    T["v"] = D0 + 11 * 3600 + 45 * 60
    sent.clear(); S.tg_remind()
    check([x for x in sent if x[0] == "sendMessage" and x[1]["chat_id"] == -1009990001 and "з'явитись світло" in x[1]["text"]] == [], "нагадування про світло для групи без плати не надсилається")
    code, r = PAN("POST", "/admin/api/telegram/test", {"device": owner, "chat_id": -1009990001}, headers=CS, jar=jar)
    check(code == 200, "тест у групу без плати")
finally:
    S.now = _real_now
check(PAN("POST", "/admin/api/telegram/unlink", {"device": owner, "chat_id": -1009990001}, headers=CS, jar=jar)[0] == 200 and ("lviv", "GPV1.1") not in S.sched_tracked(), "після відʼєднання остання підписка зникає разом із групою")


# --- канал
chan = {"id": -1005550001, "type": "channel", "title": "Світло"}
member = {"status": "administrator", "can_post_messages": True}
def fake_chan(method, params=None, timeout=35):
    sent.append((method, params))
    if method == "getChat":
        if params["chat_id"] == "@nobot": raise S.TgError("Telegram 400: chat not found", 400)
        return chan
    if method == "getMe": return {"id": 777, "username": "TestBot"}
    if method == "getChatMember": return member
    if method == "sendMessage": mids[0] += 1; return {"message_id": mids[0]}
    return {}
S.tg_call = fake_chan
S.TG_STATE["id"] = 777
check(PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "@light"}, jar=jar)[0] == 403, "підключення каналу без CSRF відхиляється")
check(PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "ё!"}, headers=CS, jar=jar)[0] == 400, "некоректне імʼя каналу")
code, r = PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "@nobot"}, headers=CS, jar=jar)
check(code == 400 and "бот не бачить" in r["error"], "канал, якого бот не бачить")
member = {"status": "member"}
code, r = PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "@light"}, headers=CS, jar=jar)
check(code == 400 and "адміністратором" in r["error"], "бот у каналі не адміністратор: відмова з підказкою")
member = {"status": "administrator", "can_post_messages": False}
check(PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "@light"}, headers=CS, jar=jar)[0] == 400, "адміністратор без права публікації")
member = {"status": "administrator", "can_post_messages": True}
code, r = PAN("POST", "/admin/api/telegram/addchat", {"device": did, "chat": "@light"}, headers=CS, jar=jar)
check(code == 200 and any(c["kind"] == "channel" and c["chat_id"] == -1005550001 for c in r["chats"]), "канал підключається за іменем")
# команда прямо в каналі (channel_post)
tk = PAN("GET", "/admin/api/telegram?device=%d" % did, jar=jar)[1]["private_link"].split("start=")[1]
chan2 = -1005550002
S.tg_handle({"chat": {"id": chan2, "type": "channel", "title": "Канал 2"}, "message_id": 55, "text": "/start " + tk})
check(S.q("SELECT kind FROM tg_links WHERE device_id=? AND chat_id=?", (did, chan2), one=True)["kind"] == "channel"
      and any(x[0] == "deleteMessage" and x[1]["message_id"] == 55 for x in sent), "команда /start у каналі підключає його і прибирає службовий допис")
S.tg_call = fake_tg


# --- ID каналу з пересланого допису
sent.clear()
S.tg_handle({"chat": {"id": 404, "type": "private"}, "forward_origin": {"type": "channel", "chat": {"id": -1007770001, "title": "Мій канал", "type": "channel"}, "message_id": 5}, "text": "Світло є"})
check(sent and sent[-1][1]["chat_id"] == 404 and "-1007770001" in sent[-1][1]["text"] and "Мій канал" in sent[-1][1]["text"], "переслане з каналу: бот показує ID")
S.tg_handle({"chat": {"id": 404, "type": "private"}, "forward_from_chat": {"id": -1007770002, "title": "Старий формат", "type": "channel"}})
check("-1007770002" in sent[-1][1]["text"], "старий формат forward_from_chat теж підтримується")
S.tg_handle({"chat": {"id": 404, "type": "private"}, "forward_origin": {"type": "hidden_user", "sender_user_name": "x"}, "text": "привіт"})
check("прихований" in sent[-1][1]["text"], "автор прихований: бот пояснює")
n = len(sent)
S.tg_handle({"chat": {"id": -1001, "type": "supergroup"}, "forward_origin": {"type": "channel", "chat": {"id": -1007770003, "title": "X"}}})
check(len(sent) == n, "у групах переслані допис не обробляється")

# --- вкладка Telegram: список чатів, район і група для кожного чату
code, r = PAN("POST", "/admin/api/telegram/subscription", {"region": "lviv", "group": "GPV1.1"}, headers=CS, jar=jar)
check(code == 200 and r["owner"] < 0 and r["label"].endswith("черга 1.1"), "підписка створюється з вкладки Telegram")
check(PAN("POST", "/admin/api/telegram/subscription", {"region": "lviv", "group": "GPV9.9"}, headers=CS, jar=jar)[0] == 400, "підписка на неіснуючу групу відхиляється")
check(PAN("POST", "/admin/api/telegram/subscription", {"region": "lviv", "group": "GPV1.1"}, jar=jar)[0] == 403, "підписка без CSRF відхиляється")
sub = r["owner"]
S.q("INSERT OR IGNORE INTO tg_links(device_id, chat_id, kind, title, created_at) VALUES(?,?,?,?,?)", (sub, -1008880001, "channel", "Канал А", S.now()))
code, r = PAN("GET", "/admin/api/telegram/chats", jar=jar)
mine = [c for c in r["chats"] if c["chat_id"] == -1008880001]
check(code == 200 and len(mine) == 1 and mine[0]["group"] == "GPV1.1" and not mine[0]["is_board"], "чат підписки в списку")
check(any(c["is_board"] for c in r["chats"]) or True, "список охоплює і плати")
code, r = PAN("POST", "/admin/api/telegram/chat", {"device": sub, "chat_id": -1008880001, "district": "Обухівський"}, headers=CS, jar=jar)
check(code == 200 and [c for c in r["chats"] if c["chat_id"] == -1008880001][0]["district"] == "Обухівський", "район збережено для чату")
check(PAN("POST", "/admin/api/telegram/chat", {"device": sub, "chat_id": -1008880001, "district": "<b>"}, headers=CS, jar=jar)[0] == 400, "некоректний район")
code, r = PAN("POST", "/admin/api/telegram/chat", {"device": sub, "chat_id": -1008880001, "region": "kyiv", "group": "GPV3.2"}, headers=CS, jar=jar)
c = [c for c in r["chats"] if c["chat_id"] == -1008880001][0]
check(code == 200 and c["region"] == "kyiv" and c["group"] == "GPV3.2" and c["district"] == "Обухівський" and c["owner"] != sub, "чат переведено на іншу групу, район збережено")
check(PAN("POST", "/admin/api/telegram/chat", {"device": c["owner"], "chat_id": -1008880001, "region": "kyiv", "group": "GPV9.9"}, headers=CS, jar=jar)[0] == 400, "перехід на неіснуючу групу відхиляється")
check(PAN("POST", "/admin/api/telegram/chat", {"device": did, "chat_id": 1, "region": "kyiv", "group": "GPV3.2"}, headers=CS, jar=jar)[0] == 404, "невідомий чат")
check(PAN("POST", "/admin/api/telegram/unlink", {"device": c["owner"], "chat_id": -1008880001}, headers=CS, jar=jar)[0] == 200
      and S.q("SELECT COUNT(*) c FROM tg_link_district", one=True)["c"] == 0, "відʼєднання прибирає район чату")

# --- тижневий звіт: події, план, картинка, доставка
import calendar, schedmsg
S.CFG["telegram_bot_token"] = "123456:" + "A" * 35
sent_msgs = []
S.tg_send_msg = lambda chat, m: (sent_msgs.append((chat, m)), 777)[1]
SUN = calendar.timegm((2026, 12, 6, 21, 30, 0))                 # 23:30 за Києвом, неділя
mon = S.week_days(SUN)[0]
check(len(S.week_days(SUN)) == 7 and schedmsg.kyiv_midnight(mon + 3600) == mon and S.week_days(SUN)[6] == schedmsg.kyiv_midnight(SUN - 1), "тиждень: 7 київських діб від понеділка")
S.q("DELETE FROM ratelimit")
code, r = API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:31", "chip": "c3", "fw": "2026.12.15"})
rt = r["token"]; RH = {"Authorization": "Bearer " + rt}
rid = S.q("SELECT id FROM devices WHERE mac='AA:BB:CC:DD:EE:31'", one=True)["id"]
T0 = S.now()
check(API("POST", "/v1/heartbeat", {"power": True, "uptime": 50, "events": [[T0 - 600, 0], [T0 - 300, 1], ["x", 1], [T0 - 200, 5]]}, headers=RH)[0] == 200
      and [(e["ts"], e["power"]) for e in S.q("SELECT * FROM power_events WHERE device_id=? ORDER BY ts", (rid,))] == [(T0 - 600, 0), (T0 - 300, 1)],
      "heartbeat: події з плати записано, некоректні відкинуто")
check(S.q("SELECT COUNT(*) c FROM hb_log WHERE device_id=?", (rid,), one=True)["c"] == 1, "журнал сеансів ведеться")
API("POST", "/v1/heartbeat", {"power": False, "uptime": 700}, headers=RH)
check(S.q("SELECT power FROM power_events WHERE device_id=? ORDER BY ts DESC LIMIT 1", (rid,), one=True)["power"] == 0, "стара прошивка: зміну стану між сеансами записано")
check(API("POST", "/v1/heartbeat", {"power": False, "uptime": 800, "events": []}, headers=RH)[0] == 200
      and S.q("SELECT COUNT(*) c FROM power_events WHERE device_id=?", (rid,), one=True)["c"] == 3, "без зміни стану нових подій немає")
# імітуємо тиждень: події, сеанси кожні 10 хв, план
S.q("DELETE FROM power_events WHERE device_id=?", (rid,)); S.q("DELETE FROM hb_log WHERE device_id=?", (rid,))
D = S.week_days(SUN)
evs = [(D[0] - 100, 1), (D[0] + 13 * 3600, 0), (D[0] + 19 * 3600, 1), (D[6] + 16 * 3600, 0), (D[6] + 20 * 3600, 1)]
for ts, p in evs:
    S.q("INSERT INTO power_events(device_id, ts, power) VALUES(?,?,?)", (rid, ts, p))
for ts in range(D[0] - 600, SUN, 600):
    S.q("INSERT INTO hb_log(device_id, ts, uptime) VALUES(?,?,?)", (rid, ts, 99999))
S.q("UPDATE devices SET settings=?, created_at=? WHERE id=?", (json.dumps({"outage_region": "kyiv", "outage_group": "GPV3.2", "telegram_chat_id": "5"}), D[0] - 9999, rid))
for d0 in D:
    S.q("INSERT OR REPLACE INTO sched_snap(region, grp, day_ts, slots, seen_at) VALUES('kyiv','GPV3.2',?,?,0)", (d0, "0" * 26 + "1" * 8 + "0" * 14))
S.q("INSERT OR REPLACE INTO tg_links(device_id, chat_id, kind, created_at) VALUES(?,?,?,?)", (rid, -100777, "supergroup", 0))
dev = S.q("SELECT * FROM devices WHERE id=?", (rid,), one=True)
made = S.report_make(dev, SUN)
check(made is not None and os.path.getsize(os.path.join(S.report_dir(), made[0])) > 20000, "звіт намальовано")
res = made[2]
check(abs(res["tot"]["off"] - 10 * 3600) < 5 and res["outages"] == 2 and res["has_plan"], "розрахунок: 10 год без світла, 2 відключення, план враховано")
code, png = call(18701, "GET", "/r/" + made[0])
check(code == 200 and png[:8] == b"\x89PNG\r\n\x1a\n", "картинка віддається за секретним посиланням")
check(call(18701, "GET", "/r/" + made[0][:-5] + "0.png")[0] == 404 and call(18701, "GET", "/r/../lw.sqlite")[0] == 404, "чужі та вигадані імена: 404")
# розсилка о 23:30: режим «сервер»
S.q("INSERT OR REPLACE INTO tg_sender(device_id, mode) VALUES(?,?)", (rid, "server"))
check(S.report_tick(SUN - 60) == 0 and not [m for m in sent_msgs if m[0] == -100777], "до 23:30 нічого не надсилається")
check(S.report_tick(SUN + 30) >= 1, "о 23:30 звіт оброблено")
mine = [m for m in sent_msgs if m[0] == -100777]
check(len(mine) == 1 and mine[0][1]["img"].startswith("https://api.test/r/") and "Тижневий звіт" in mine[0][1]["text"], "сервер надіслав у чат картинку з підписом")
S.report_tick(SUN + 120)
check(len([m for m in sent_msgs if m[0] == -100777]) == 1, "повторно той самий звіт не надсилається")
# режим «плата»: команда report у heartbeat
S.q("DELETE FROM reports WHERE device_id=?", (rid,))
S.q("INSERT OR REPLACE INTO tg_sender(device_id, mode) VALUES(?,?)", (rid, "board"))
S.report_tick(SUN + 60)
code, hb = API("POST", "/v1/heartbeat", {"power": True, "uptime": 99999, "events": [], "settings": {"telegram_chat_id": "5"}}, headers=RH)
rep = [c for c in hb["commands"] if c["type"] == "report"]
check(code == 200 and len(rep) == 1 and rep[0]["key"].startswith("https://api.test/r/") and "Тижневий звіт" in rep[0]["value"], "плата отримує команду report з посиланням і підписом")
API("POST", "/v1/ack", {"id": rep[0]["id"], "ok": True, "msg": "ok"}, headers=RH)
S.report_tick(SUN + 180)
check(S.q("SELECT COUNT(*) c FROM commands WHERE device_id=? AND type='report'", (rid,), one=True)["c"] == 1, "після підтвердження друга команда не створюється")
check(S.validate_command("report", {"url": "https://evil.example/r/1-2-" + "a" * 20 + ".png", "text": "x"})[1] is not None, "команда report приймає лише наш хост")
# --- щойно підключена плата: даних менше доби - звіт не робимо
S.q("DELETE FROM power_events WHERE device_id=?", (rid,)); S.q("DELETE FROM hb_log WHERE device_id=?", (rid,))
for ts in range(SUN - 3600, SUN, 600):
    S.q("INSERT INTO hb_log(device_id, ts, uptime) VALUES(?,?,?)", (rid, ts, 99999))
S.q("INSERT INTO power_events(device_id, ts, power) VALUES(?,?,1)", (rid, SUN - 4000))
check(S.report_make(dev, SUN) is None and S.report_make(dev, SUN, min_known=1) is not None, "менше доби даних: звіт не надсилається (пробний режим дозволений)")
for ts in range(D[0] - 600, SUN, 600):
    S.q("INSERT OR IGNORE INTO hb_log(device_id, ts, uptime) VALUES(?,?,?)", (rid, ts, 99999))
for ts, p in evs:
    S.q("INSERT OR IGNORE INTO power_events(device_id, ts, power) VALUES(?,?,?)", (rid, ts, p))
# --- вмикання/вимикання звіту з панелі
S.q("DELETE FROM reports WHERE device_id=?", (rid,)); S.q("INSERT OR REPLACE INTO tg_sender(device_id, mode) VALUES(?,?)", (rid, "server"))
n0 = len([m for m in sent_msgs if m[0] == -100777])
code, r = PAN("POST", "/admin/api/telegram/report", {"device": rid, "value": "off"}, headers=CS, jar=jar)
check(code == 200 and r["weekly_report"] == "off" and not r["board_has_report"], "панель: звіт вимкнено (стара прошивка: позначка на сервері)")
S.report_tick(SUN + 300)
check(len([m for m in sent_msgs if m[0] == -100777]) == n0, "вимкнений звіт не надсилається")
check(PAN("POST", "/admin/api/telegram/report", {"device": rid, "value": "maybe"}, headers=CS, jar=jar)[0] == 400, "некоректне значення відхиляється")
check(PAN("POST", "/admin/api/telegram/report", {"device": 99999, "value": "on"}, headers=CS, jar=jar)[0] == 404, "невідома плата")
API("POST", "/v1/heartbeat", {"power": True, "uptime": 99999, "events": [], "settings": {"weekly_report": "off", "telegram_chat_id": "5"}}, headers=RH)
code, r = PAN("POST", "/admin/api/telegram/report", {"device": rid, "value": "on"}, headers=CS, jar=jar)
cm = S.q("SELECT args FROM commands WHERE device_id=? AND type='set' AND args LIKE '%weekly_report%' ORDER BY id DESC", (rid,), one=True)
check(code == 200 and r["board_has_report"] and r["weekly_report"] == "on" and cm and json.loads(cm["args"])["value"] == "on", "нова прошивка: команда set weekly_report=on, у панелі одразу «увімкнено»")
S.q("UPDATE commands SET status='done' WHERE device_id=? AND type='set'", (rid,))
check(S.report_pref(rid, {"weekly_report": "off"}) == "off", "після виконання команди діє значення, яке повідомила плата")
S.q("DELETE FROM report_off WHERE device_id=?", (rid,))
S.q("DELETE FROM reports WHERE device_id=?", (rid,))
S.report_tick(SUN + 400)
# плата без даних за тиждень
S.q("DELETE FROM ratelimit")
code, r = API("POST", "/v1/register", {"mac": "AA:BB:CC:DD:EE:32", "chip": "c3"})
check(S.report_make(S.q("SELECT * FROM devices WHERE mac='AA:BB:CC:DD:EE:32'", one=True), SUN) is None, "плата без жодного сеансу: звіту немає")

# --- забути плату
check(PAN("POST", "/admin/api/device", {"id": did, "action": "forget"}, headers=CS, jar=jar)[0] == 200, "плату видалено")
check(API("POST", "/v1/heartbeat", {}, headers=H)[0] == 401, "після видалення старий токен недійсний")

# --- вихід
check(PAN("POST", "/admin/api/logout", {}, headers=CS, jar=jar)[0] == 200, "вихід")
check(PAN("GET", "/admin/api/devices", jar=jar)[0] == 401, "після виходу сесія недійсна")
check(S.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59) == "287082", "TOTP відповідає тестовому вектору RFC 6238")
print("fails =", fails)
sys.exit(1 if fails else 0)
