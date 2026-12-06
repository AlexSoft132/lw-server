"""Тексти повідомлень про графіки відключень і виявлення змін.

Це точний порт логіки з прошивки (light_watcher.h): ті самі тексти, закреслені години за добу, режим заміни,
картинки. Модуль нічого не знає про базу і мережу: на вході слоти діб, на виході тексти.
Слоти доби: рядок із 48 символів (півгодини): "0" світло є, "1" немає за графіком, "2" можливо.
"""
import re
import datetime
import zlib

SCH_MARK = "@@SCH\n"
CHANGE_IMG_BASE = "https://raw.githubusercontent.com/AlexSoft132/outage-data/images/"
DTEK_IMG = "https://raw.githubusercontent.com/uapowerguardkit/outage-data-ua/main/images/"
OE_IMG = "https://raw.githubusercontent.com/yaroslav2901/OE_OUTAGE_DATA/main/images/"
# код регіону -> (каталог з картинками, лише "-emergency")
REGION_IMG = {
    "kyiv": (DTEK_IMG + "kyiv/", False),
    "kyiv-region": (DTEK_IMG + "kyiv-region/", False),
    "dnipro": (DTEK_IMG + "dnipro/", False),
    "odesa": (DTEK_IMG + "odesa/", False),
    "vinnytsia": ("https://raw.githubusercontent.com/vn-progr/gpv-voe-vinnytsia/main/images/Vinnytsiaoblenerho/", True),
    "zhytomyr": (OE_IMG + "Zhytomyroblenergo/", True),
    "zaporizhzhia": (OE_IMG + "Zaporizhzhiaoblenergo/", True),
    "lviv": (OE_IMG + "Lvivoblenerho/", True),
    "ivano-frankivsk": (OE_IMG + "Prykarpattiaoblenerho/", True),
    "ternopil": (OE_IMG + "Ternopiloblenerho/", True),
    "zakarpattia": (OE_IMG + "Zakarpattiaoblenerho/", True),
    "khmelnytskyi": (OE_IMG + "Khmelnytskoblenerho/", True),
    "chernihiv": (OE_IMG + "Chernihivoblenergo/", True),
    "cherkasy": (OE_IMG + "Cherkasyoblenergo/", True),
    "poltava": (OE_IMG + "Poltavaoblenergo/", True),
    "kharkiv": (OE_IMG + "Kharkivoblenerho/", True),
    "rivne": (OE_IMG + "Rivneoblenergo/", True),
}
WEEKDAYS = ["Неділя", "Понеділок", "Вівторок", "Середа", "Четвер", "П'ятниця", "Субота"]


# ----------------------------------------------------------------------------- час (Київ)
def _last_sunday(year, month):
    d = datetime.date(year, month, 31)
    return d - datetime.timedelta(days=(d.weekday() + 1) % 7)


def kyiv_offset(ts):
    """Зсув Києва відносно UTC у секундах: літній час з останньої неділі березня до останньої неділі жовтня (01:00 UTC)."""
    y = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).year
    a = datetime.datetime.combine(_last_sunday(y, 3), datetime.time(1), datetime.timezone.utc).timestamp()
    b = datetime.datetime.combine(_last_sunday(y, 10), datetime.time(1), datetime.timezone.utc).timestamp()
    return 3 * 3600 if a <= ts < b else 2 * 3600


def kyiv_midnight(ts):
    """Unix-час останньої київської півночі."""
    off = kyiv_offset(ts)
    local = ts + off
    return int(local - local % 86400 - off)


def pick_days(days, now):
    """Знаходить доби "сьогодні" і "завтра" серед [{"ts", "slots"}] (допуск, як у прошивці)."""
    mid = kyiv_midnight(now)
    d0 = d1 = None
    for d in days:
        diff = d["ts"] - mid
        if -6 * 3600 < diff < 6 * 3600:
            d0 = d
        elif 18 * 3600 < diff < 30 * 3600:
            d1 = d
    return d0, d1


# ----------------------------------------------------------------------------- допоміжне
def slot_time(i):
    return "%02d:%02d" % ((i // 2) % 24, (i % 2) * 30)


def end_time(i):
    return "24:00" if i == 48 else slot_time(i)


def duration(minutes):
    if minutes < 60:
        return "~%d хв" % minutes
    if minutes % 60 == 0:
        return "~%d год" % (minutes // 60)
    return "~%.1f год" % (minutes / 60.0)


def group_label(g):
    return g[3:] if g.startswith("GPV") else g


def runs(slots, v="1"):
    out, i = [], 0
    while i < 48:
        if str(slots[i]) == v:
            j = i
            while j < 48 and str(slots[j]) == v:
                j += 1
            out.append((i, j))
            i = j
        else:
            i += 1
    return out


def day_hash(slots):
    return zlib.crc32(slots.encode()) or 1


def struck_add(lst, s, e):
    """Додає закреслений інтервал (не більше 8, найстаріший витісняється)."""
    if (s, e) in lst:
        return
    if len(lst) >= 8:
        del lst[0]
    lst.append((s, e))


def struck_remove(lst, s, e):
    if (s, e) in lst:
        lst.remove((s, e))


def date_ua(day_ts):
    t = datetime.datetime.fromtimestamp(day_ts + 6 * 3600 + kyiv_offset(day_ts + 6 * 3600), datetime.timezone.utc)
    return "%02d.%02d.%04d" % (t.day, t.month, t.year), WEEKDAYS[(t.weekday() + 1) % 7]


def html_escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# ----------------------------------------------------------------------------- тексти
def day_message(day, is_today, group, struck=None):
    date, wd = date_ua(day["ts"])
    r = "🗓 <b><i>Оновлено графік відключень на %s, %s (%s), для черги %s:</i></b>\n\n" % (
        "сьогодні" if is_today else "завтра", date, wd, group_label(group))
    new = runs(day["slots"])
    old = sorted((s, e) for s, e in (struck or []) if 0 <= s < e <= 48)
    for s, e in old:
        r += "<s>🕐 %s - %s (%s)</s>\n" % (slot_time(s), end_time(e), duration((e - s) * 30))
    if old and new:
        r += "\n"
    for s, e in new:
        r += "🕐 %s - %s (%s)\n" % (slot_time(s), end_time(e), duration((e - s) * 30))
    if not new:
        r += "💡 Відключень не заплановано\n"
    return r


def image_url(region, group, cache_bust, image_mode="weekly", for_change=False):
    if image_mode == "none":
        return ""
    if not region or region == "off" or not group.startswith("GPV") or "." not in group[3:]:
        return ""
    a, b = group[3:].split(".", 1)
    if not a or not b:
        return ""
    if image_mode == "changes" and for_change and "/" not in region:
        return "%s%s/gpv-%s-%s.png?v=%d" % (CHANGE_IMG_BASE, region, a, b, cache_bust)
    if region.startswith("oe/"):
        base, suffix = OE_IMG + region[3:] + "/", "-emergency"
    elif region.startswith("vn/"):
        base, suffix = "https://raw.githubusercontent.com/vn-progr/gpv-voe-vinnytsia/main/images/%s/" % region[3:], "-emergency"
    else:
        base, emergency = REGION_IMG.get(region, ("", False))
        suffix = "-emergency" if emergency else ""
    if not base:
        return ""
    if not suffix and image_mode == "days":
        suffix = "-emergency"
    return "%sgpv-%s-%s%s.png?v=%d" % (base, a, b, suffix, cache_bust)


def compose(d0, d1, group, region, image_mode="weekly", for_change=False, st0=None, st1=None, cache_bust=0):
    """Повертає (картинка, текст)."""
    if d0 and d1:
        m = day_message(d0, True, group, st0) + "\n" + day_message(d1, False, group, st1)
    elif d0:
        m = day_message(d0, True, group, st0)
    elif d1:
        m = day_message(d1, False, group, st1)
    else:
        return "", ""
    return image_url(region, group, cache_bust, image_mode, for_change), m


def daily_message(now, days, group, region, image_mode, replace, cache_bust=0):
    d0, _ = pick_days(days, now)
    if not d0:
        return None
    img, text = compose(d0, None, group, region, image_mode, False, cache_bust=cache_bust)
    return {"img": img, "text": text, "sched": bool(replace)}


def test_message(now, days, group, region, image_mode, cache_bust=0):
    d0, d1 = pick_days(days, now)
    img, text = compose(d0, d1, group, region, image_mode, False, cache_bust=cache_bust)
    if not text:
        return None
    return {"img": img, "text": text + "\n🧪 <i>Тест: повідомлення надіслано з панелі</i>\n", "sched": False}


def attention_message(text):
    t = text if len(text) <= 900 else text[:900] + "…"
    return {"img": "", "text": "⚠️ <b>Повідомлення від оператора</b>\n\n" + html_escape(t) + "\n", "sched": False}


_WORD = re.compile(r"[A-Za-z\u0400-\u04FF]+(?:['-][A-Za-z\u0400-\u04FF]+)*")
_CONJ = ("та", "і", "й", "або")


def district_stems(district):
    out = []
    for part in re.split(r"[,;]", (district or "").lower()):
        part = part.strip()
        if part:
            out.append(part[:len(part) - 3] if len(part) > 7 else part[:4])   # «білоцерківський» ловить і «білоцерківського»
    return out


def district_mentions(text):
    """Райони, названі в тексті оператора («... Обухівський район», «Бучанський та Вишгородський райони»)."""
    t = (text or "").lower()
    w = list(_WORD.finditer(t))
    res = []
    for i in range(1, len(w)):
        if not w[i].group().startswith("район"):
            continue
        k = i - 1
        res.append(w[k].group())
        while k >= 1:
            gap = t[w[k - 1].end():w[k].start()]
            if "," in gap:
                res.append(w[k - 1].group())
                k -= 1
            elif k >= 2 and w[k - 1].group() in _CONJ:
                res.append(w[k - 2].group())
                k -= 2
            else:
                break
    return res


def district_match(text, district):
    """True, якщо оголошення стосується вашого району (або район не обрано / в тексті не названо жодного)."""
    want = district_stems(district)
    if not want:
        return True
    mentions = district_mentions(text)
    if not mentions:
        return True
    return any(m.startswith(s) for m in mentions for s in want)


def attention_key(text):
    """Ключ для порівняння оголошень: лише літери (без цифр, дат, пробілів і розділових знаків)."""
    return "".join(ch for ch in (text or "").lower() if ch.isalpha())


def attention_hash(text):
    return "2" if not text else "%08x" % (zlib.crc32(text.encode()) | 0x10)


# ----------------------------------------------------------------------------- виявлення змін
def new_state():
    return {"ts0": 0, "h0": 0, "ts1": 0, "h1": 0, "prev": None, "struck": [[], []]}


def detect_changes(st, now, days, group, region, image_mode="weekly", replace=True, new_day_image="days", cache_bust=0):
    """Порівнює новий графік зі збереженим станом. Повертає (повідомлення, новий_стан); st не змінюється.
    Повідомлення: [{"img", "text", "sched"}]. Перший запуск (стан порожній) лише запам'ятовує графік."""
    st = {"ts0": st.get("ts0", 0), "h0": st.get("h0", 0), "ts1": st.get("ts1", 0), "h1": st.get("h1", 0),
          "prev": st.get("prev"), "struck": [list(map(tuple, k)) for k in (st.get("struck") or [[], []])]}
    out = []
    d0, d1 = pick_days(days, now)
    day = [d0, d1]
    if not d0 and not d1:
        return out, st
    mid = kyiv_midnight(now)
    had_baseline = bool(st["ts0"] or st["ts1"])
    prev = st["prev"] if (st["prev"] and len(st["prev"]) == 96) else None
    any_change = real_change = False
    nts, nh = [0, 0], [0, 0]
    oldp = [None, None]
    nst = [[], []]
    for k in range(2):
        if not day[k]:
            continue
        nts[k] = day[k]["ts"]
        nh[k] = day_hash(day[k]["slots"])
        found = changed = False
        if st["ts0"] == nts[k]:
            found, changed = True, st["h0"] != nh[k]
            if changed and prev and replace:
                oldp[k] = prev[:48]
            if replace:
                nst[k] = list(st["struck"][0])
        elif st["ts1"] == nts[k]:
            found, changed = True, st["h1"] != nh[k]
            if changed and prev and replace:
                oldp[k] = prev[48:]
            if replace:
                nst[k] = list(st["struck"][1])
        send = (changed if found else True) if had_baseline else False
        any_change = any_change or send
        real_change = real_change or (send and found)
    if replace:
        for k in range(2):
            if not day[k]:
                continue
            cur = runs(day[k]["slots"])
            if oldp[k]:
                for s, e in runs(oldp[k]):
                    if (s, e) not in cur:
                        struck_add(nst[k], s, e)
            for s, e in cur:
                struck_remove(nst[k], s, e)
    if any_change:
        if real_change:
            img, text = compose(d0, d1, group, region, image_mode, True,
                                nst[0] if replace and nst[0] else None, nst[1] if replace and nst[1] else None, cache_bust)
        else:
            # З'явилась лише нова доба (змін старих немає): закреслені години сьогодні лишаються, інакше вони зникли б із повідомлення
            img, text = compose(d0, d1, group, region, new_day_image, False,
                                nst[0] if replace and nst[0] else None, nst[1] if replace and nst[1] else None, cache_bust)
        if text:
            out.append({"img": img, "text": text, "sched": bool(replace)})
    keep = [[0] * 48, [0] * 48]
    have = [False, False]
    for k in range(2):
        if day[k]:
            have[k] = True
            keep[k] = [int(c) for c in day[k]["slots"]]
    ots, oh = [st["ts0"], st["ts1"]], [st["h0"], st["h1"]]
    for k in range(2):           # якщо доби в джерелі тимчасово немає - не стираємо її хеш
        if nts[k] != 0:
            continue
        for j in range(2):
            diff = ots[j] - mid
            inrange = (-6 * 3600 < diff < 6 * 3600) if k == 0 else (18 * 3600 < diff < 30 * 3600)
            if ots[j] != 0 and inrange:
                nts[k], nh[k] = ots[j], oh[j]
                if prev:
                    keep[k] = list(prev[j * 48:(j + 1) * 48])
                    have[k] = True
                if replace:
                    nst[k] = list(st["struck"][j])
    st["ts0"], st["h0"], st["ts1"], st["h1"] = nts[0], nh[0], nts[1], nh[1]
    st["struck"] = [nst[0] if replace else [], nst[1] if replace else []]
    st["prev"] = (keep[0] + keep[1]) if (have[0] or have[1]) else None
    return out, st


# ----------------------------------------------------------------------------- нагадування за N хвилин
def timeline(days, now):
    """96 слотів: сьогодні (0..47) + завтра (48..95); 3 - невідомо. None, якщо немає графіка на сьогодні."""
    d0, d1 = pick_days(days, now)
    if not d0:
        return None
    tl = [3] * 96
    for off, d in ((0, d0), (48, d1)):
        if d:
            for i, c in enumerate(d["slots"]):
                tl[off + i] = int(c)
    return tl


def next_outage(tl, cur):
    """Початок і кінець найближчого планового відключення після поточного слота: (i, e) або None."""
    i = cur
    while i < 96 and tl[i] == 1:
        i += 1
    while i < 96 and tl[i] != 1:
        i += 1
    if i >= 96:
        return None
    e = i
    while e < 96 and tl[e] == 1:
        e += 1
    return i, e


def expected_restore(tl, cur):
    """Індекс слота, з якого має зʼявитись світло, якщо зараз (або наступного слота) відключення за графіком; інакше None."""
    i = cur
    if tl[i] != 1 and i + 1 < 96 and tl[i + 1] == 1:
        i += 1
    if tl[i] != 1:
        return None
    e = i
    while e < 96 and tl[e] == 1:
        e += 1
    return e


def reminders(now, days, power_on, window, done_start, done_restore):
    """Нагадування, які пора надіслати. Повертає список (вид, мітка_часу, повідомлення), вид: "start" або "restore"."""
    tl = timeline(days, now)
    if tl is None:
        return []
    mid = kyiv_midnight(now)
    cur = min(95, max(0, (now - mid) // 1800))
    out = []
    if power_on is None or power_on:       # None: стан світла невідомий (підписка на групу без плати): лише про початок відключення
        n = next_outage(tl, cur)
        if n:
            st = mid + n[0] * 1800
            if now < st <= now + window and done_start != st:
                when = ("завтра " if n[0] >= 48 else "") + slot_time(n[0]) + " - " + slot_time(n[1])
                out.append(("start", st, {"img": "", "sched": False,
                            "text": "⏰ <b>Через %d хв планове відключення</b>\n\n🗓 %s\n" % ((st - now + 59) // 60, when)}))
    else:
        e = expected_restore(tl, cur)
        if e is not None:
            rt = mid + e * 1800
            if now < rt <= now + window and done_restore != rt:
                when = slot_time(e) + (" (завтра)" if e > 48 else "")
                out.append(("restore", rt, {"img": "", "sched": False,
                            "text": "⏰ <b>Через %d хв за графіком має з'явитись світло</b>\n\n🗓 Очікуємо о %s\n" % ((rt - now + 59) // 60, when)}))
    return out
