import re
import threading
import time
from modules.config import APP_NAME

THROTTLE_SECONDS = 10
_last_sent = {}


def clean(text, limit=180):
    text = re.sub(r"[^A-Za-z0-9 .,:;()\-_/%|]", "", str(text))
    return text[:limit]


def _show(title, message):
    try:
        from winotify import Notification, audio
        toast = Notification(
                        app_id=APP_NAME,
            title=title,
            msg=message,
            duration="long",
        )
        toast.set_audio(audio.Default, loop=False)
        toast.show()
    except Exception:
        pass


def desktop_notify(source, severity, details):
    key = (source, severity)
    now = time.time()
    if now - _last_sent.get(key, 0) < THROTTLE_SECONDS:
        return
    _last_sent[key] = now
    title = clean(source + " alert, " + severity, 60)
    message = clean(details)
    threading.Thread(target=_show, args=(title, message), daemon=True).start()