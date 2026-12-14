# -*- coding: utf-8 -*-
"""مشغّل الوكيل: بيقرا رابط السحابة والمفتاح من ملفات الإعداد ويشغّل router_agent."""
import io, json, os, sys, time

CFG = os.path.join(os.path.expanduser("~"), ".config", "opencode")
SVC = os.path.join(CFG, "router_dash_service.json")
SEC = os.path.join(CFG, "router_dash_secrets.json")
HERE = os.path.dirname(os.path.abspath(__file__))

# نسخة واحدة بس: لو فيه وكيل شغّال بنبضة حديثة → نخرج فورًا (يمنع وكيلين مع بعض)
try:
    _pid, _ts = io.open(os.path.join(HERE, "agent_heartbeat.txt"), encoding="utf-8").read().split()
    if time.time() - float(_ts) < 30:
        print("فيه وكيل شغّال بالفعل (pid=%s) — خروج." % _pid)
        sys.exit(0)
except Exception:
    pass

try:
    svc = json.load(io.open(SVC, encoding="utf-8"))
    sec = json.load(io.open(SEC, encoding="utf-8"))
except Exception as e:
    print("محتاج ملفات الإعداد:", e)
    sys.exit(2)

url = (svc.get("url") or "").rstrip("/")
key = (sec.get("agent_key") or "").strip()
if not url or not key:
    print("URL أو AGENT_KEY ناقص:", SVC, SEC)
    sys.exit(2)

os.environ["CLOUD_URL"] = url
os.environ["AGENT_KEY"] = key

sys.path.insert(0, HERE)
os.chdir(HERE)
print("agent -> %s" % url, flush=True)
import router_agent
sys.exit(router_agent.main() or 0)