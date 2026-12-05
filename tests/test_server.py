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

# --- забути плату
check(PAN("POST", "/admin/api/device", {"id": did, "action": "forget"}, headers=CS, jar=jar)[0] == 200, "плату видалено")
check(API("POST", "/v1/heartbeat", {}, headers=H)[0] == 401, "після видалення старий токен недійсний")

# --- вихід
check(PAN("POST", "/admin/api/logout", {}, headers=CS, jar=jar)[0] == 200, "вихід")
check(PAN("GET", "/admin/api/devices", jar=jar)[0] == 401, "після виходу сесія недійсна")
check(S.totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59) == "287082", "TOTP відповідає тестовому вектору RFC 6238")
print("fails =", fails)
sys.exit(1 if fails else 0)
