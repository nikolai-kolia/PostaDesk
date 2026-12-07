import hashlib
import json
import time
from datetime import datetime
from email.utils import parseaddr, parsedate_to_datetime
from urllib import error, request

from store import Problem


class Firstmail:
    endpoint = "https://firstmail.ltd/api/v1/email/messages"

    def __init__(self, store):
        self.store = store

    def messages(self, email):
        key, password = self.store.credentials(email)
        payload = json.dumps(dict(email=email, password=password, folder="INBOX", limit=50)).encode()
        # Never forward credentials through a redirect.
        class NoRedirect(request.HTTPRedirectHandler):
            def redirect_request(self, *args):
                return None
        call = request.Request(self.endpoint, data=payload, headers={"X-API-KEY":key,"Content-Type":"application/json"})
        try:
            opener = request.build_opener(NoRedirect)
            with opener.open(call, timeout=10) as response:
                raw = response.read(8 * 1024 * 1024 + 1)
            if len(raw) > 8 * 1024 * 1024:
                raise ValueError()
            data = json.loads(raw)
            if data.get("success") is not True:
                raise Problem("Firstmail отклонил запрос. Проверьте API-ключ и пароль этого ящика.")
            messages = data["data"]["messages"]
            if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
                raise ValueError()
            return messages
        except error.HTTPError as ex:
            if ex.code in (401,403):
                raise Problem("Firstmail отклонил авторизацию. Проверьте API-ключ и пароль этого ящика.") from None
            raise Problem("Firstmail временно не принимает запрос. Повторите проверку позже.") from None
        except (error.URLError, OSError, TimeoutError):
            raise Problem("Нет соединения с Firstmail. Проверьте сеть и повторите попытку.") from None
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Problem("Firstmail вернул ответ неожиданного формата.") from None


def fingerprint(m):
    fields = [m.get(k) for k in ("id","message_id","from","subject","date")]
    return hashlib.sha256(json.dumps(fields, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def arrived(messages, baseline, since):
    for m in messages:
        sender = m.get("from", "")
        if isinstance(sender, dict):
            sender = sender.get("email") or sender.get("address", "")
        email = parseaddr(str(sender))[1].lower()
        if email.rpartition("@")[2] not in {"accountprotection.microsoft.com","account.microsoft.com",
                                            "microsoft.com","microsoftonline.com"}:
            continue
        if fingerprint(m) in baseline:
            continue
        date = m.get("date")
        try:
            if isinstance(date, (float, int)):
                timestamp = float(date)
            else:
                try:
                    parsed = datetime.fromisoformat(str(date).replace("Z","+00:00"))
                except ValueError:
                    parsed = parsedate_to_datetime(str(date))
                # An undated or ambiguous provider timestamp cannot establish freshness.
                if parsed.tzinfo is None:
                    continue
                timestamp = parsed.timestamp()
            if int(since) <= timestamp <= time.time() + 120:
                return True
        except (OverflowError, OSError, ValueError, TypeError, AttributeError):
            continue
    return False

