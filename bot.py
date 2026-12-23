#!/usr/bin/env python3
"""NextiPress Telegram bot — runs on Mira's VM.
Commands: /start /help /status (site check as a queued job) /ping
Token comes from env TELEGRAM_BOT_TOKEN, never hardcoded.
"""
import os, re, time, json, urllib.request, urllib.parse, threading, queue, uuid

TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
API = f"https://api.telegram.org/bot{TOKEN}"
SITE = "https://nextipress.shop"
jobs = queue.Queue()
demo_state = {}  # chat_id -> {"step":..., "name":..., "category":...}
CATEGORIES = ["Electronics", "Fashion", "Cosmetics", "Grocery", "Baby Products", "Pharmacy"]
DEMO_API_URL = os.environ.get("NEXTIPRESS_DEMO_API_URL", "")
DEMO_API_SECRET = os.environ.get("NEXTIPRESS_DEMO_API_SECRET", "")

def slugify(name):
    slug = re.sub(r"[^a-z0-9]+", "", name.lower())
    return slug[:30] or "demo"

def send_buttons(chat_id, text, rows):
    api("sendMessage", chat_id=chat_id, text=text,
        reply_markup=json.dumps({"inline_keyboard": rows}))

def create_demo(chat_id, name, category):
    slug = slugify(name)
    if not DEMO_API_URL:
        send(chat_id, f"Preview mode (backend API ekhono connect hoy nai)\n"
                      f"Demo store hobe: {name}\nCategory: {category}\n"
                      f"URL: https://{slug}.nextipress.shop\nFREE30 trial shoho ready hobe.")
        return
    payload = json.dumps({"shopName": name, "slug": slug, "category": category,
                          "promoCode": "FREE30"}).encode()
    req = urllib.request.Request(DEMO_API_URL, data=payload, headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {DEMO_API_SECRET}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            result = json.loads(r.read())
        send(chat_id, f"Demo store ready!\n{result.get('storeUrl', 'https://'+slug+'.nextipress.shop')}\n"
                      f"Admin: {result.get('adminUrl', '-')}")
    except Exception as e:
        send(chat_id, f"Demo create fail: {e}")

def api(method, **params):
    data = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(f"{API}/{method}", data=data)
    with urllib.request.urlopen(req, timeout=35) as r:
        return json.loads(r.read())

def send(chat_id, text):
    api("sendMessage", chat_id=chat_id, text=text)

def check_site():
    t0 = time.time()
    try:
        req = urllib.request.Request(SITE, headers={"User-Agent": "NextiPressBot/1.0"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, round(time.time() - t0, 2)
    except Exception as e:
        return f"error: {e}", round(time.time() - t0, 2)

def worker():
    while True:
        job_id, chat_id = jobs.get()
        send(chat_id, f"Job {job_id}: checking {SITE} ...")
        status, secs = check_site()
        send(chat_id, f"Job {job_id} done\nSite: {SITE}\nStatus: {status}\nResponse time: {secs}s")
        jobs.task_done()

def main():
    if not TOKEN:
        raise SystemExit("TELEGRAM_BOT_TOKEN env not set")
    threading.Thread(target=worker, daemon=True).start()
    offset = 0
    print("NextiPress bot polling...", flush=True)
    while True:
        try:
            updates = api("getUpdates", offset=offset, timeout=30).get("result", [])
        except Exception as e:
            print("poll error", e, flush=True); time.sleep(3); continue
        for u in updates:
            offset = u["update_id"] + 1
            cq = u.get("callback_query")
            if cq:
                chat_id = cq["message"]["chat"]["id"]
                data = cq.get("data") or ""
                api("answerCallbackQuery", callback_query_id=cq["id"])
                st = demo_state.get(chat_id, {})
                if data.startswith("cat:") and st.get("step") == "category":
                    st["category"] = data[4:]; st["step"] = "confirm"
                    send_buttons(chat_id,
                        f"Shop: {st['name']}\nCategory: {st['category']}\n"
                        f"URL: https://{slugify(st['name'])}.nextipress.shop\nCreate korbo?",
                        [[{"text": "Create demo store", "callback_data": "demo:create"},
                          {"text": "Cancel", "callback_data": "demo:cancel"}]])
                elif data == "demo:create" and st.get("step") == "confirm":
                    send(chat_id, "Demo store banacchi...")
                    create_demo(chat_id, st["name"], st["category"])
                    demo_state.pop(chat_id, None)
                elif data == "demo:cancel":
                    demo_state.pop(chat_id, None)
                    send(chat_id, "Cancel holo.")
                continue
            msg = u.get("message") or {}
            text = (msg.get("text") or "").strip()
            chat_id = (msg.get("chat") or {}).get("id")
            if not chat_id:
                continue
            st = demo_state.get(chat_id)
            if st and st.get("step") == "name" and text and not text.startswith("/"):
                st["name"] = text; st["step"] = "category"
                rows = [[{"text": c, "callback_data": f"cat:{c}"}] for c in CATEGORIES]
                send_buttons(chat_id, f"{text} — category konta?", rows)
            elif text.startswith("/demo"):
                demo_state[chat_id] = {"step": "name"}
                send(chat_id, "Demo store banabo. Shop er naam ta likho:")
            elif text.startswith("/start") or text.startswith("/help"):
                send(chat_id, "Assalamu alaikum, NextiPress bot.\n/status - site check (job queue)\n/ping - bot alive kina")
            elif text.startswith("/ping"):
                send(chat_id, "pong, bot VM-e cholche.")
            elif text.startswith("/status"):
                job_id = uuid.uuid4().hex[:8]
                jobs.put((job_id, chat_id))
                send(chat_id, f"Job {job_id} queue-te porlo, position {jobs.qsize()}")
            else:
                send(chat_id, "Bujhlam na. /help dao.")

if __name__ == "__main__":
    main()
