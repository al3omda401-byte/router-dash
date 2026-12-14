# Router Dashboard — Cloud + Local Agent

الواجهة على Render، والراوتر بيتحكم فيه وكيل محلي على جهاز المالك
(الراوتر على شبكة البيت ومش متاح من الإنترنت).

## السحابة (Render)
- Start: `python cloud_app.py` · Health: `/healthz` · منصّة free (بتفضل صاحية لأن الوكيل بيسأل كل 1.2s)
- env: `AGENT_KEY` (سر الوكيل) · `DASH_PASS` (باسورد اللوحة) · `DASH_USER`=admin

## الوكلاء على جهاز المالك (Windows)
| الملف | الوظيفة |
|---|---|
| `agent_start.py` | يقرا رابط السحابة + المفتاح ويشغّل الوكيل (نسخة واحدة بس) |
| `router_agent.py` | الوكيل: بيسحب الأوامر (1.2s) · يرفع الحالة (8s) · السرعة (2s) · الأحداث |
| `agent_guard.py` | **حاجب**: يرجّع الوكيل لو مات/علّق · يرجّع الـ Task لو اتعمله Disable · بيصحّي Render كل 45s |
| `router_tool.py` | الأداة نفسها (Router + الواجهة + عدّادات السرعة) |
| `cloud_app.py` | نسخة السحابة (نفس الواجهة + بوابة دخول بكوكي + ريلاي) |

### التشغيل
```
set CLOUD_URL=https://<service>.onrender.com
set AGENT_KEY=<نفس سر الوكيل>
python agent_start.py
```
الـ Task Scheduler: `RouterDashGuard` (AtLogOn + كل 5 دقايق) + `RouterDashAgent` (AtLogOn + كل 15 دقيقة).
الحاجب بيتأكد من **نبضة** `agent_heartbeat.txt` (كل 5 ثواني) فالموت/التعليق بيتكشف في أقل من دقيقة.

## ملاحظات
- باسورد الراوتر **مش بيتبعت للسحابة أبدًا** — عايش في `config.ini` على الجهاز.
- الرابط العام محمي بكوكي موقّع (`POST /login`)، و`/healthz` مفتوح للـ health check بس.
