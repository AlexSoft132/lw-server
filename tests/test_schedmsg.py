import os, sys, datetime
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import schedmsg as M

fails = 0
def check(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m)
    fails += 0 if c else 1

def slots(*iv):
    s = ["0"] * 48
    for a, b in iv:
        for i in range(a, b):
            s[i] = "1"
    return "".join(s)

D0 = 1796421600          # 05.12.2026 00:00 за Києвом
NOW = D0 + 12 * 3600
G, R = "GPV3.2", "kyiv-region"

check(M.kyiv_midnight(NOW) == D0, "київська північ взимку (UTC+2)")
summer = int(datetime.datetime(2026, 7, 10, 9, 0, tzinfo=datetime.timezone.utc).timestamp())
check(M.kyiv_midnight(summer) == int(datetime.datetime(2026, 7, 9, 21, 0, tzinfo=datetime.timezone.utc).timestamp()), "київська північ влітку (UTC+3)")
check(M.kyiv_offset(int(datetime.datetime(2026, 3, 29, 0, 59, tzinfo=datetime.timezone.utc).timestamp())) == 7200 and
      M.kyiv_offset(int(datetime.datetime(2026, 3, 29, 1, 0, tzinfo=datetime.timezone.utc).timestamp())) == 10800, "перехід на літній час 29.03.2026 о 01:00 UTC")
check(M.date_ua(D0) == ("05.12.2026", "Субота"), "дата і день тижня")

def days(a, b=None):
    d = [{"ts": D0, "slots": a}]
    if b is not None:
        d.append({"ts": D0 + 86400, "slots": b})
    return d

def run(st, a, b=None, now=NOW, **kw):
    return M.detect_changes(st, now, days(a, b), G, R, kw.get("image_mode", "changes"), kw.get("replace", True), "days", 777)

A = slots((4, 12), (28, 36))
msgs, st = run(M.new_state(), A)
check(msgs == [] and st["ts0"] == D0, "перший запуск тихо запамʼятовує графік")
msgs, st1 = run(st, A)
check(msgs == [], "без змін повідомлень немає")

B = slots((6, 14), (28, 36))      # 03:00-07:00 замість 02:00-06:00
msgs, st2 = run(st1, B)
check(len(msgs) == 1 and msgs[0]["sched"], "зміна дає одне повідомлення з позначкою заміни")
t = msgs[0]["text"]
check("<s>🕐 02:00 - 06:00 (~4 год)</s>\n\n🕐 03:00 - 07:00 (~4 год)\n🕐 14:00 - 18:00 (~4 год)\n" in t, "закреслений старий інтервал, порожній рядок, новий список")
check(t.startswith("🗓 <b><i>Оновлено графік відключень на сьогодні, 05.12.2026 (Субота), для черги 3.2:</i></b>"), "заголовок як у прошивці")
check(msgs[0]["img"] == "https://raw.githubusercontent.com/AlexSoft132/outage-data/images/kyiv-region/gpv-3-2.png?v=777", "картинка змін")

C = slots((6, 14), (30, 38))      # другий зсув: 15:00-19:00
msgs, st3 = run(st2, C)
t = msgs[0]["text"]
i1, i2, i3 = t.index("<s>🕐 02:00"), t.index("<s>🕐 14:00"), t.index("\n\n🕐 03:00")
check(i1 < i2 < i3 and "🕐 15:00 - 19:00" in t, "закреслені години накопичуються за весь день і йдуть угорі за часом")

msgs, st4 = run(st3, slots((4, 12), (30, 38)))
t = msgs[0]["text"]
check("<s>🕐 02:00" not in t and "<s>🕐 14:00" in t and "<s>🕐 03:00" in t, "інтервал, що повернувся в графік, більше не закреслений")

# нова доба "завтра" з'являється: без закреслень, звичайна картинка дня
msgs, st5 = run(st4, slots((4, 12), (30, 38)), slots((10, 20)))
check(len(msgs) == 1 and "на завтра" in msgs[0]["text"] and msgs[0]["img"].endswith("gpv-3-2-emergency.png?v=777"), "нова доба: повідомлення з картинкою «days»")
msgs, st6 = run(st5, slots((4, 12), (30, 38)), slots((10, 20)))
check(msgs == [] and st6["ts1"] == D0 + 86400, "після цього тиша")
# режим «усі повідомлення»: закреслень немає, позначки заміни немає
msgs, _ = run(st6, slots((6, 14), (30, 38)), slots((10, 20)), replace=False)
check(len(msgs) == 1 and "<s>" not in msgs[0]["text"] and not msgs[0]["sched"], "режим all: без закреслень і без заміни")
# доба тимчасово зникла з джерела: стан не губиться
msgs, st7 = M.detect_changes(st6, NOW, [{"ts": D0, "slots": slots((4, 12), (30, 38))}], G, R, "changes", True, "days", 1)
check(msgs == [] and st7["ts1"] == D0 + 86400 and st7["prev"] is not None, "якщо завтрашньої доби немає, її хеш зберігається")
msgs, st8 = M.detect_changes(st7, NOW, days(slots((4, 12), (30, 38)), slots((10, 20))), G, R, "changes", True, "days", 1)
check(msgs == [], "а коли вона повернулась без змін, повідомлення немає")

# щоденне
dm = M.daily_message(NOW, days(A, slots()), G, R, "days", True, 5)
check(dm["sched"] and "на сьогодні" in dm["text"] and "на завтра" not in dm["text"] and dm["img"].endswith("gpv-3-2-emergency.png?v=5"), "щоденне: лише сьогодні, позначка заміни")
check(M.daily_message(NOW, [{"ts": D0 - 86400, "slots": A}], G, R, "days", True) is None, "щоденне без графіка на сьогодні: None")
check("💡 Відключень не заплановано" in M.day_message({"ts": D0, "slots": slots()}, True, G), "порожній графік")
check("<s>" not in M.day_message({"ts": D0, "slots": A}, True, G), "без закреслених")
# картинки
check(M.image_url("lviv", "GPV1.1", 3, "weekly") == "https://raw.githubusercontent.com/yaroslav2901/OE_OUTAGE_DATA/main/images/Lvivoblenerho/gpv-1-1-emergency.png?v=3", "Львів: лише -emergency")
check(M.image_url("kyiv", "GPV3.2", 3, "none") == "" and M.image_url("off", "GPV3.2", 3) == "" and M.image_url("dnipro-cek", "GPV3.2", 3) == "", "без картинки")
check(M.image_url("oe/Zhytomyroblenergo", "GPV2.1", 9, "changes", True).endswith("images/Zhytomyroblenergo/gpv-2-1-emergency.png?v=9"), "oe/…: картинка джерела")
check(M.attention_hash("") == "2" and M.attention_hash("a") != M.attention_hash("b"), "хеш оголошення")

# нагадування
W = 15 * 60
dd = days(slots((20, 28)))                       # відключення 10:00-14:00
t_ = D0 + 9 * 3600 + 50 * 60                     # 09:50
r = M.reminders(t_, dd, True, W, 0, 0)
check(len(r) == 1 and r[0][0] == "start" and r[0][1] == D0 + 10 * 3600 and "Через 10 хв планове відключення" in r[0][2]["text"] and "🗓 10:00 - 14:00" in r[0][2]["text"], "нагадування про відключення за 10 хв")
check(M.reminders(t_, dd, True, W, D0 + 10 * 3600, 0) == [], "вже надіслане нагадування не повторюється")
check(M.reminders(D0 + 9 * 3600 + 30 * 60, dd, True, W, 0, 0) == [], "за 30 хв ще рано")
check(M.reminders(t_, dd, False, W, 0, 0) == [], "світла немає й відключення ще не почалось: нагадування про світло немає")
r = M.reminders(D0 + 13 * 3600 + 45 * 60, dd, False, W, 0, 0)
check(len(r) == 1 and r[0][0] == "restore" and "Через 15 хв за графіком має з'явитись світло" in r[0][2]["text"] and "Очікуємо о 14:00" in r[0][2]["text"], "нагадування про світло")
check(M.reminders(D0 + 13 * 3600 + 45 * 60, dd, True, W, 0, 0) == [], "світло є: нагадування про світло не потрібне")
dd2 = days(slots(), slots((4, 8)))               # завтра 02:00-04:00
r = M.reminders(D0 + 86400 + 1 * 3600 + 50 * 60, [{"ts": D0 + 86400, "slots": slots((4, 8))}, {"ts": D0 + 2 * 86400, "slots": slots()}], True, W, 0, 0)
check(len(r) == 1 and "Через 10 хв" in r[0][2]["text"] and "🗓 02:00 - 04:00" in r[0][2]["text"], "нагадування наступної доби о 02:00")
check(M.reminders(D0 + 23 * 3600 + 50 * 60, dd2, True, W, 0, 0) == [], "завтрашнє відключення о 02:00 ще далеко")
check(M.reminders(NOW, [], True, W, 0, 0) == [], "без графіка нагадувань немає")

# --- фільтр району
BC = "За наказом НЕК Укренерго 05.12 діють стабілізаційні відключення. Через аварію в мережі знеструмлено частково Білоцерківський район. Тут графіки не діють."
OB = "Через аварію в мережі знеструмлено частково Обухівський район. Тут графіки не діють."
check(M.district_match(BC, "Білоцерківський"), "район збігається: надсилаємо")
check(not M.district_match(OB, "Білоцерківський"), "інший район: не надсилаємо")
check(M.district_match(OB, ""), "район не обрано: надсилаємо все")
check(M.district_match("Відключення по всій області", "Білоцерківський"), "район у тексті не названо: надсилаємо всім")
check(M.district_match("Обухівський та Білоцерківський райони", "білоцерківський"), "перелік через «та»")
check(not M.district_match("Бучанський, Обухівський райони", "Білоцерківський"), "перелік через кому без нашого району")
check(M.district_match("у Білоцерківського району знеструмлено", "Білоцерківський"), "відмінок «Білоцерківського»")
check(M.district_match(OB, "Обухівський; Бучанський"), "кілька районів у налаштуванні")
check(not M.district_match("Київська область, Обухівський район", "Київ"), "назва області не вважається районом")

# --- нова доба «завтра» з'явилась, а закреслені години сьогодні мають лишитися
def _s(*iv):
    s = ["0"] * 48
    for a, b in iv:
        for i in range(a, b):
            s[i] = "1"
    return "".join(s)
_old = [{"ts": D0, "slots": _s((16, 29), (36, 44))}]
_mid = [{"ts": D0, "slots": _s((16, 29), (36, 42))}]
_new = [{"ts": D0, "slots": _s((16, 29), (36, 42))}, {"ts": D0 + 86400, "slots": _s((31, 40))}]
_, _st = M.detect_changes(M.new_state(), NOW, _old, "GPV4.2", "kyiv-region", "changes", True, "days", 0)
_m, _st = M.detect_changes(_st, NOW + 60, _mid, "GPV4.2", "kyiv-region", "changes", True, "days", 0)
check(_st["struck"][0] == [(36, 44)], "закреслена година запам'ятана")
_m, _st = M.detect_changes(_st, NOW + 120, _new, "GPV4.2", "kyiv-region", "changes", True, "days", 0)
check(len(_m) == 1 and "<s>🕐 18:00 - 22:00" in _m[0]["text"] and "на завтра" in _m[0]["text"], "поява завтрашньої доби не губить закреслені години сьогодні")
print("fails =", fails)
sys.exit(1 if fails else 0)
