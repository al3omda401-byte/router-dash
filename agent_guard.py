# -*- coding: utf-8 -*-
"""
حاجب الوكيل: يتأكد إن الوكيل المحلي شغّال دايماً + يرجّع الـ Task لو اتوقف.

- كل 45 ثانية: لو الوكيل مش شغّال → يشغّله.
- لو الوكيل شغّال بس السحابة بتقول "مش متصل" 3 مرات ورا بعض → يقتله ويشغّله من جديد (لو علّق).
- لو الـ Task بتاع الوكيل اتعمله Disable → يرجّعه Enable.
- بيضرب /healthz كل دورة عشان خدمة Render المجانية ماتنامش.

بيشتغل بـ pythonw (من غير أي نافذة).
"""
import io, json, os, re, subprocess, sys, time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
CFG = os.path.join(os.path.expanduser("~"), ".config", "opencode")
SVC = os.path.join(CFG, "router_dash_service.json")
LOG = os.path.join(HERE, "agent_guard.log")
NO_WIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DETACHED = getattr(subprocess, "DETACHED_PROCESS", 0)
PYW = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
if not os.path.exists(PYW):
    PYW = sys.executable

INTERVAL = 45
TASK = "RouterDashAgent"
HEARTBEAT = os.path.join(HERE, "agent_heartbeat.txt")


def log(msg):
    line = "%s %s" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    try:
        with io.open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def running():
    """بيرجّع True لو الوكيل شغّال فعلًا (بنبضة حديثة، أو процесса كاحتياطي)."""
    try:
        raw = io.open(HEARTBEAT, encoding="utf-8").read().split()
        pid, ts = int(raw[0]), float(raw[1])
        if time.time() - ts < 20:
            return [pid]
    except Exception:
        pass
    return _running_wmic()


def _running_wmic():
    try:
        out = subprocess.run(["wmic", "process", "where", "name='pythonw.exe'", "get", "ProcessId,CommandLine"],
                             capture_output=True, text=True, timeout=15, encoding="utf-8",
                             errors="replace", creationflags=NO_WIN).stdout or ""
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        if "agent_start" in line or "router_agent" in line:
            m = re.search(r"(\d+)\s*$", line.strip())
            if m:
                pids.append(int(m.group(1)))
    return pids


def start_agent():
    try:
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        p = subprocess.Popen([PYW, "agent_start.py"], cwd=HERE, env=env,
                             creationflags=NO_WIN | DETACHED,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        log("started agent pid=%d" % p.pid)
        return True
    except Exception as e:
        log("start failed: %r" % e)
        return False


def kill_agent(pids):
    for pid in pids:
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True,
                           timeout=10, creationflags=NO_WIN)
            log("killed hung agent pid=%d" % pid)
        except Exception:
            pass


def task_enabled():
    """(موجود؟, enabled؟) — بنعتبر "معطّل/Disabled" هي الحالة الوحيدة السيئة."""
    try:
        out = subprocess.run(["schtasks", "/Query", "/TN", TASK, "/FO", "LIST"],
                             capture_output=True, text=True, timeout=15, encoding="utf-8",
                             errors="replace", creationflags=NO_WIN).stdout or ""
    except Exception:
        return (False, False)
    if not out.strip():
        return (False, False)
    low = out.lower()
    disabled = ("disabled" in low) or ("معطل" in out) or ("معطّل" in out) or ("موقوف" in out)
    return (True, not disabled)


def cloud_agent_ok():
    try:
        import urllib.request
        svc = json.load(io.open(SVC, encoding="utf-8"))
        url = (svc.get("url") or "").rstrip("/")
        if not url:
            return None
        with urllib.request.urlopen(url + "/healthz", timeout=25) as r:
            return bool(json.loads(r.read().decode()).get("agent"))
    except Exception:
        return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    log("guard up (interval=%ds, pyw=%s)" % (INTERVAL, os.path.basename(PYW)))
    bad = 0
    while True:
        try:
            pids = running()
            if not pids:
                log("agent not running -> starting")
                start_agent()
                bad = 0
            else:
                ok = cloud_agent_ok()
                if ok is False:
                    bad += 1
                    if bad >= 3:
                        log("agent alive but cloud says offline x%d -> restart" % bad)
                        kill_agent(pids)
                        time.sleep(3)
                        start_agent()
                        bad = 0
                elif ok is True:
                    bad = 0
            exists, en = task_enabled()
            if exists and not en:
                subprocess.run(["schtasks", "/Change", "/TN", TASK, "/ENABLE"],
                               capture_output=True, timeout=15, creationflags=NO_WIN)
                log("re-enabled task %s" % TASK)
            elif not exists:
                log("task %s missing (الوكيل شغّال برضه من الحاجب)" % TASK)
        except Exception as e:
            log("loop error: %r" % e)
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()