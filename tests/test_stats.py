import os, sys, calendar, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import stats as T, schedmsg as M

fails = 0
def check(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m)
    fails += 0 if c else 1

# 30.11.2026 00:00 за Києвом (UTC+2)
D0 = calendar.timegm((2026, 11, 29, 22, 0, 0))
days = [D0 + i * 86400 for i in range(7)]
check(all(M.kyiv_midnight(d + 3600) == d for d in days), "доби - київські півночі")
END = days[6] + int(23.5 * 3600)
H = 3600
# фактичні відключення (доба, від, до) у годинах
out = [(0, 13.0, 19.6), (1, 10.4, 16.4), (1, 17.0, 18.3), (1, 20.1, 24), (2, 6.6, 13.8), (2, 16.2, 23.4), (3, 13, 21), (4, 9.8, 15.7), (4, 20.3, 24),
       (5, 8, 14.4), (5, 17.9, 21.2), (6, 16, 20.6)]
ev = [(D0 - 1000, 1)]
for d, a, b in out:
    ev.append((int(days[d] + a * H), 0))
    if b < 24 or d < 6:
        ev.append((int(days[d] + b * H), 1))
ev.sort()
# heartbeat кожні 10 хв, uptime великий
hb = [(t, 100000) for t in range(D0 - 3600, END, 600)]
slots = lambda offs: "".join("1" if any(a * 2 <= i < b * 2 for a, b in offs) else "0" for i in range(48))
plans = {days[0]: slots([(13, 19.5), (22, 24)]), days[1]: slots([(0, 3), (10.5, 16), (20.5, 23.5)]), days[2]: slots([(6.5, 13), (16, 23.5)]),
         days[3]: slots([(3, 7.5), (13, 21.5)]), days[4]: slots([(1.5, 3), (9.5, 15.5), (20, 24)]), days[5]: slots([(8, 14.5), (18, 21)]),
         days[6]: slots([(14.5, 20.5)])}
r = T.build_week(ev, hb, D0 - 86400, plans, days, END)
t = r["tot"]
check(abs(t["off"] - sum(min(b, 24) - a for d, a, b in out if d < 6) * H - (20.6 - 16) * H) < 2, "сума без світла збігається з подіями")
check(r["outages"] == 12 - 1 + 0 or r["outages"] == 12 or r["outages"] == 11, "кількість відключень: %d" % r["outages"])
check(abs(t["on"] + t["off"] - (END - D0)) < 2, "світло + темрява = весь період (даних без пропусків)")
check(r["agree_pct"] is not None and 70 < r["agree_pct"] <= 100, "збіг із планом: %.0f%%" % r["agree_pct"])
# 23:00 -> 02:00 через північ: одне відключення
ev2 = [(D0 - 10, 1), (days[1] - 3600, 0), (days[1] + 7200, 1)]
r2 = T.build_week(ev2, hb, D0 - 86400, {}, days, END)
check(r2["outages"] == 1 and abs(r2["longest_off"] - 3 * H) < 2, "відключення через північ рахується один раз")
check(not r2["has_plan"] and r2["agree_pct"] is None, "без плану: збігу немає")
# розрив зв'язку з перезавантаженням -> невідомо
hb3 = [(t_, 100000) for t_ in range(D0 - 3600, days[2], 600)] + [(t_, t_ - (days[2] + 6 * H)) for t_ in range(days[2] + 6 * H + 60, END, 600)]
r3 = T.build_week([(D0 - 10, 1)], hb3, D0 - 86400, {}, days, END)
unk = sum(b - a for d in r3["days"] for a, b, s in d["segs"] if s is None)
check(abs(unk - 6 * H) < 700, "плата була вимкнена 6 год -> невідомо: %.1f год" % (unk / H))
# плата зареєстрована посеред тижня
r4 = T.build_week([], [(t_, 5000) for t_ in range(days[3], END, 600)], days[3], {}, days, END)
check(r4["days"][0]["on"] == 0 and r4["days"][0]["off"] == 0, "до першого сеансу даних немає")
# кінець о 23:30: решта доби - невідомо
last = r["days"][6]["segs"][-1]
check(last[1] == END, "остання доба закінчується о 23:30")
cap = T.caption(r, M.kyiv_offset)
check("23:30" in cap and "06.12" in cap and "30.11" in cap, "підпис містить період і час: " + cap.replace("\n", " | "))
p = os.path.join(tempfile.mkdtemp(), "w.png")
T.render(r, p, M.kyiv_offset, "тест")
check(os.path.getsize(p) > 20000, "PNG створено: %d байт" % os.path.getsize(p))
os.system("cp %s /tmp/week_test.png" % p)
print("fails =", fails)
sys.exit(1 if fails else 0)
