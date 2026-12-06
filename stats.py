"""Тижнева статистика світла: розрахунок за подіями плати та планом, картинка PNG (Pillow), підпис для Telegram.
Модуль не залежить від server.py: усі дані передаються аргументами."""
import os

DAY = 86400
GAP = 1500              # секунд без heartbeat, після яких вважаємо, що зв'язку немає
MONTHS = ["січня", "лютого", "березня", "квітня", "травня", "червня", "липня", "серпня", "вересня", "жовтня", "листопада", "грудня"]
WD = ["ПН", "ВТ", "СР", "ЧТ", "ПТ", "СБ", "НД"]

BG, FG, MUTED = (15, 20, 25), (230, 237, 243), (139, 152, 165)
C_ON, C_OFF, C_PON, C_POFF, C_UNK, GRID = (61, 220, 132), (255, 107, 91), (242, 201, 76), (74, 85, 96), (43, 51, 59), (38, 48, 58)

FONT_DIRS = ("/usr/share/fonts/truetype/dejavu/", "/usr/share/fonts/dejavu/", "/usr/share/fonts/TTF/", os.path.dirname(__file__) + "/")


def fmt(sec):
    m = int(round(sec / 60.0))
    return "%dгод %02dхв" % (m // 60, m % 60)


def fmt_signed(sec):
    return ("+" if sec >= 0 else "−") + fmt(abs(sec))


# ----------------------------------------------------------------------------- інтервали
def merge(ivs):
    out = []
    for a, b in sorted(i for i in ivs if i[1] > i[0]):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def overlap(ivs, a, b):
    return sum(max(0, min(y, b) - max(x, a)) for x, y in ivs)


def plan_off(day_start, slots):
    """Інтервали, коли за планом світла немає ('1' у півгодинних слотах)."""
    if not slots or len(slots) != 48:
        return None
    return merge([(day_start + i * 1800, day_start + (i + 1) * 1800) for i, ch in enumerate(slots) if ch == "1"])


def timeline(events, hbs, t0, t1, first_seen, gap=GAP):
    """Стан за проміжок [t0, t1): список (a, b, стан) зі станом 1 - світло є, 0 - немає, None - невідомо.
    events: [(ts, power)] за зростанням (включно зі старішими за t0); hbs: [(ts, uptime)] за зростанням (від t0 - доба)."""
    state = None
    for ts, p in events:
        if ts <= t0:
            state = p
    segs, cur = [], t0
    for ts, p in events:
        if ts <= t0:
            continue
        if ts >= t1:
            break
        segs.append((cur, ts, state))
        cur, state = ts, p
    segs.append((cur, t1, state))
    unk = []
    if first_seen and first_seen > t0:
        unk.append((t0, min(first_seen, t1)))
    prev = None
    for ts, up in hbs:
        if prev is not None:
            g = ts - prev
            if g > gap and up + 60 < g:                 # між сеансами плата перезавантажувалась: частину проміжку її не було
                unk.append((prev, max(prev, ts - up)))
        prev = ts
    if prev is None:
        unk.append((t0, t1))
    elif t1 - prev > gap:
        unk.append((prev, t1))
    unk = merge([(max(a, t0), min(b, t1)) for a, b in unk])
    pts = sorted({t0, t1} | {x for s in segs for x in s[:2]} | {x for u in unk for x in u})
    out = []
    for a, b in zip(pts, pts[1:]):
        if b <= a or b > t1 or a < t0:
            continue
        mid = (a + b) / 2.0
        st = next((s[2] for s in segs if s[0] <= mid < s[1]), None)
        if any(u[0] <= mid < u[1] for u in unk):
            st = None
        if out and out[-1][2] == st:
            out[-1] = (out[-1][0], b, st)
        else:
            out.append((a, b, st))
    return out


# ----------------------------------------------------------------------------- розрахунок
def build_week(events, hbs, first_seen, plans, days, end):
    """days: список початків діб (київська північ) від понеділка; plans: {початок_доби: рядок слотів або None}; end: до якого моменту рахуємо."""
    t0 = days[0]
    segs = timeline(events, hbs, t0, end, first_seen)
    res = {"days": [], "end": end, "start": t0}
    pl_all = []
    tot = {"on": 0, "off": 0, "pon": 0, "poff": 0, "agree": 0, "cmp": 0}
    for i, d0 in enumerate(days):
        d1 = days[i + 1] if i + 1 < len(days) else d0 + DAY
        po = plan_off(d0, plans.get(d0))
        row = {"start": d0, "stop": d1, "segs": [(max(a, d0), min(b, d1), s) for a, b, s in segs if b > d0 and a < d1 and max(a, d0) < min(b, d1)],
               "plan": po, "on": 0, "off": 0, "pon": None, "poff": None}
        for a, b, s in row["segs"]:
            if s == 1:
                row["on"] += b - a
            elif s == 0:
                row["off"] += b - a
        known = [(a, b) for a, b, s in row["segs"] if s is not None]
        if po is not None:
            pl_all += po
            poff = sum(overlap(po, a, b) for a, b in known)
            kn = sum(b - a for a, b in known)
            row["poff"], row["pon"] = poff, kn - poff
            agree = 0
            for a, b, s in row["segs"]:
                if s is None:
                    continue
                o = overlap(po, a, b)
                agree += o if s == 0 else (b - a) - o
            tot["agree"] += agree
            tot["cmp"] += kn
            tot["pon"] += row["pon"]
            tot["poff"] += row["poff"]
        tot["on"] += row["on"]
        tot["off"] += row["off"]
        res["days"].append(row)
    # відключення й найдовші проміжки за весь тиждень (через північ рахуємо одним)
    off_ivs = merge([(a, b) for a, b, s in segs if s == 0])
    on_ivs = merge([(a, b) for a, b, s in segs if s == 1])
    pl_all = merge(pl_all)
    starts = [a for a, b in off_ivs if a > t0 or any(s[1] == a and s[2] == 1 for s in segs)]
    res.update(tot=tot, outages=len(off_ivs), longest_off=max([b - a for a, b in off_ivs] or [0]),
               longest_on=max([b - a for a, b in on_ivs] or [0]))
    with_plan = [a for a in starts if any(d["plan"] is not None and d["start"] <= a < d["stop"] for d in res["days"])]
    near = sum(1 for a in with_plan if any(abs(a - pa) <= 900 for pa, pb in pl_all))
    res["near_pct"] = (100.0 * near / len(with_plan)) if with_plan else None
    res["agree_pct"] = (100.0 * tot["agree"] / tot["cmp"]) if tot["cmp"] else None
    res["has_plan"] = tot["cmp"] > 0
    known = tot["on"] + tot["off"]
    res["on_pct"] = (100.0 * tot["on"] / known) if known else None
    res["known_days"] = max(1.0, known / float(DAY))
    return res


def date_str(ts, kyiv_offset):
    import datetime
    d = datetime.datetime.utcfromtimestamp(ts + kyiv_offset(ts))
    return d.day, d.month, d.year


def caption(r, kyiv_offset, board=""):
    t = r["tot"]
    d1, m1, _ = date_str(r["start"], kyiv_offset)
    d2, m2, _ = date_str(r["end"] - 1, kyiv_offset)
    import datetime
    hh = datetime.datetime.utcfromtimestamp(r["end"] + kyiv_offset(r["end"]))
    lines = ["📊 <b>Тижневий звіт</b> %02d.%02d – %02d.%02d (станом на %02d:%02d)" % (d1, m1, d2, m2, hh.hour, hh.minute),
             "💡 Світло було: <b>%s</b>" % fmt(t["on"]),
             "🌑 Не було: <b>%s</b> · вимкнень: <b>%d</b>" % (fmt(t["off"]), r["outages"])]
    if r["has_plan"]:
        lines.append("📅 Збіг із розкладом: <b>%.0f%%</b>" % r["agree_pct"])
    return "\n".join(lines)


# ----------------------------------------------------------------------------- малювання
def _font(bold, size):
    from PIL import ImageFont
    names = ("DejaVuSans-Bold.ttf",) if bold else ("DejaVuSans.ttf",)
    for d in FONT_DIRS:
        for n in names:
            p = d + n
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    raise RuntimeError("не знайдено шрифт DejaVu Sans (apt install fonts-dejavu-core)")


def render(r, path, kyiv_offset, board=""):
    from PIL import Image, ImageDraw
    W, H = 1700, 1600
    im = Image.new("RGB", (W, H), BG)
    dr = ImageDraw.Draw(im)
    fT, fS, fD, fB, fL, fSm, fSum = _font(1, 38), _font(0, 24), _font(1, 30), _font(1, 21), _font(0, 21), _font(0, 18), _font(0, 25)

    def text(x, y, s, f, c, anchor="lm"):
        dr.text((x, y), s, font=f, fill=c, anchor=anchor)

    d1, m1, y1 = date_str(r["start"], kyiv_offset)
    d2, m2, y2 = date_str(r["end"] - 1, kyiv_offset)
    import datetime
    hh = datetime.datetime.utcfromtimestamp(r["end"] + kyiv_offset(r["end"]))
    title = "Тижневий звіт · %d %s – %d %s %d" % (d1, MONTHS[m1 - 1], d2, MONTHS[m2 - 1], y2)
    text(W // 2, 62, title, fT, FG, "mm")
    sub = "станом на %02d:%02d" % (hh.hour, hh.minute) + (" · " + board if board else "")
    text(W // 2, 112, sub, fS, MUTED, "mm")
    X0, X1, Y0, ROW = 145, 1317, 160, 114
    xs = lambda h: X0 + (X1 - X0) * h / 24.0
    for h in range(0, 25, 4):
        dr.line([(xs(h), Y0), (xs(h), Y0 + 7 * ROW)], fill=GRID, width=1)
        text(xs(h), Y0 + 7 * ROW + 18, str(h), fL, MUTED, "mm")
    for i, row in enumerate(r["days"]):
        y = Y0 + i * ROW
        ya, yp, hb = y + 9, y + 55, 41
        d0 = row["start"]
        px = lambda ts: xs(max(0.0, min(24.0, (ts - d0) / 3600.0)))

        def bar(yy, a, b, c):
            if b > a:
                dr.rectangle([px(a), yy, max(px(b) - 1, px(a) + 1), yy + hb], fill=c)
        bar(ya, d0, row["stop"], C_UNK)
        for a, b, s in row["segs"]:
            bar(ya, a, b, C_UNK if s is None else (C_ON if s == 1 else C_OFF))
        if row["plan"] is not None:
            end = min(r["end"], row["stop"])
            bar(yp, d0, row["stop"], C_UNK)
            bar(yp, d0, end, C_PON)
            for a, b in row["plan"]:
                bar(yp, a, min(b, end), C_POFF)
        else:
            bar(yp, d0, row["stop"], C_UNK)
            text(xs(12), yp + hb / 2, "план недоступний", fSm, MUTED, "mm")
        dd, mm_, _ = date_str(d0, kyiv_offset)
        text(35, y + 48, WD[i % 7], fD, FG)
        text(35, y + 78, "%02d.%02d" % (dd, mm_), fSm, MUTED)
        text(1352, y + 34, fmt(row["on"]), fB, C_ON)
        text(1538, y + 34, fmt(row["off"]), fB, C_OFF)
        if row["pon"] is not None:
            text(1360, y + 68, "план " + fmt(row["pon"]), fSm, C_PON)
            diff = row["on"] - row["pon"]
            text(1538, y + 68, fmt_signed(diff), fSm, C_ON if diff >= 0 else C_OFF)
    items = [(C_ON, "Світло було", 145, 1029), (C_OFF, "Світла не було", 510, 1029), (C_UNK, "Дані відсутні", 850, 1029),
             (C_PON, "За розкладом: є світло", 145, 1074), (C_POFF, "За розкладом: немає світла", 510, 1074)]
    for c, s, x, y in items:
        dr.rectangle([x, y - 11, x + 23, y + 12], fill=c)
        text(x + 34, y, s, fL, FG)
    t = r["tot"]
    lines = []
    s1 = "Світло було: %s" % fmt(t["on"])
    if r["has_plan"]:
        diff = t["on"] - t["pon"]
        s1 += ", за розкладом мало бути %s. Це на %s %s." % (fmt(t["pon"]), fmt(abs(diff)), "більше" if diff >= 0 else "менше")
    lines.append((C_ON, s1))
    s2 = "Світла не було: %s" % fmt(t["off"])
    if r["has_plan"]:
        s2 += ", за розкладом не мало бути %s." % fmt(t["poff"])
    lines.append((C_OFF, s2))
    lines.append((C_OFF, "Вимкнень за тиждень: %d. Найдовше без світла: %s. Найдовше зі світлом: %s." % (r["outages"], fmt(r["longest_off"]), fmt(r["longest_on"]))))
    if r["on_pct"] is not None:
        kd = r["known_days"]
        lines.append((C_ON, "У середньому за добу: світло %s (%.0f%%), без світла %s." % (fmt(t["on"] / kd), r["on_pct"], fmt(t["off"] / kd))))
    if r["has_plan"]:
        s5 = "Збіг із розкладом: %.0f%%." % r["agree_pct"]
        if r["near_pct"] is not None:
            s5 += " Вимкнення в межах ±15 хв від плану: %.0f%% випадків." % r["near_pct"]
        lines.append((C_PON, s5))
    for k, (c, s) in enumerate(lines):
        y = 1167 + k * 75
        dr.ellipse([100, y - 9, 118, y + 9], fill=c)
        text(145, y, s, fSum, FG)
    text(35, 1563, "Light Watcher", fL, MUTED)
    if any(d["segs"] and any(s is None for _, _, s in d["segs"]) for d in r["days"]):
        text(W - 35, 1563, "темна смуга: даних від плати немає", fSm, MUTED, "rm")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    im.save(tmp, "PNG", optimize=True)
    os.replace(tmp, path)
