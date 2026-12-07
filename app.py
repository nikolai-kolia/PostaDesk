import hmac
import json
import os
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from browser import Assistant, MASKED
from mail import Firstmail
from keepass_export import export_pair
from store import PROFILE_FIELDS, Problem, Store, format_date

BASE = Path(__file__).resolve().parent
LABELS = {"signup":"Регистрация","created":"Outlook создан","linking":"Привязка","done":"Готово"}


def default_root():
    override = os.getenv("POSTADESK_DATA")
    return Path(override) if override else BASE / "private"


def create_app(root=None, sites=None, mail_factory=Firstmail, interval=15):
    store = Store(Path(root) if root is not None else default_root())
    mail = mail_factory(store)
    assistant = Assistant(store,mail,sites,interval)
    previews = {}
    csrf = secrets.token_urlsafe(32)

    @asynccontextmanager
    async def lifespan(app):
        assistant.start()
        yield
        await run_in_threadpool(assistant.close)

    app = FastAPI(docs_url=None,redoc_url=None,openapi_url=None,lifespan=lifespan)
    app.state.store = store
    app.state.assistant = assistant
    app.mount("/static",StaticFiles(directory=BASE/"static"),name="static")
    views = Jinja2Templates(directory=BASE/"templates")
    views.env.filters["date_ru"] = format_date

    @app.middleware("http")
    async def local_only(req, call_next):
        host = req.headers.get("host","")
        if host.split(":")[0] != "127.0.0.1":
            return HTMLResponse("Откройте сайт через 127.0.0.1.",status_code=403)
        if req.method != "GET" and req.method != "HEAD":
            if (not hmac.compare_digest(req.headers.get("x-postadesk","").encode(),csrf.encode())
                or req.headers.get("origin",f"http://{host}") != f"http://{host}"):
                return JSONResponse({"error":"Обновите страницу приложения."},403)
        try:
            response = await call_next(req)
        except Exception:
            response = JSONResponse({"error":"Не удалось выполнить операцию. Проверьте доступ к локальным данным."},500)
        response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
            "X-Frame-Options":"DENY","Referrer-Policy":"no-referrer",
            "Content-Security-Policy":"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"})
        return response

    @app.exception_handler(Problem)
    async def failed(req,exc):
        return JSONResponse({"error":str(exc)},400)

    async def payload(req):
        size = 0
        chunks = []
        async for part in req.stream():
            size += len(part)
            if size > 1_048_576:
                raise Problem("Файл слишком большой. Разделите его на части до 512 КБ.")
            chunks.append(part)
        try:
            data = json.loads(b"".join(chunks))
            if not isinstance(data,dict):
                raise ValueError()
            return data
        except (ValueError,TypeError):
            raise Problem("Не удалось прочитать данные формы.") from None

    def render(req,template,**kwargs):
        return views.TemplateResponse(request=req,name=template,context=dict(
            csrf=csrf,labels=LABELS,token=uuid.uuid4().hex,**kwargs))

    @app.get("/")
    def home(request:Request):
        return render(request,"home.html",section="home",**store.summary())

    @app.get("/mailboxes")
    def jobs(request:Request):
        return render(request,"mailboxes.html",section="mailboxes",jobs=store.jobs())

    @app.get("/settings")
    def settings(request:Request):
        return render(request,"settings.html",section="settings",has_key=store.vault.exists(store.key_ref),
                      emails=sorted(store.known()),profile=store.profile())

    @app.get("/jobs/{jid}")
    def detail(request:Request,jid:str):
        j = store.job(jid)
        return render(request,"job.html",section="mailboxes",j=j,free=store.free_addresses() if j["name_blocked"] else [],
                      field_label=PROFILE_FIELDS.get(j["needed_field"]),masked=MASKED)

    @app.get("/api/jobs/{jid}")
    def state(jid:str):
        j = store.job(jid)
        return {k:j[k] for k in ("outlook","reserve","phase","note","updated","mail_seen","opened","name_blocked","actual_outlook","pwd_state","needed_field")}

    @app.post("/api/key")
    async def key(request:Request):
        key = str((await payload(request)).get("key","")).strip()
        if not key or len(key)>4096 or not key.isascii() or any(ord(c)<33 or ord(c)>126 for c in key):
            raise Problem("Введите API-ключ Firstmail без пробелов.")
        store.vault.put(store.key_ref,key)
        return {"message":"API-ключ сохранён в хранилище Windows."}

    @app.post("/api/profile")
    async def profile(request:Request):
        data = await payload(request)
        values = {k:str(data.get(k,"")).strip() for k in ["first","last","birth","country"]}
        if any(len(v)>120 for v in values.values()):
            raise Problem("Проверьте длину полей профиля.")
        if values["birth"]:
            try:
                if date.fromisoformat(values["birth"])>date.today():
                    raise ValueError()
            except ValueError:
                raise Problem("Проверьте дату рождения.") from None
        with store.db(True):
            store.vault.put(store.profile_ref,json.dumps(values,ensure_ascii=False))
        return {"message":"Личный профиль сохранён."}

    @app.post("/api/test-mail")
    async def test_mail(request:Request):
        data = await payload(request)
        email = str(data.get("email","")).lower()
        if email not in store.known():
            raise Problem("Выберите импортированный ящик.")
        await run_in_threadpool(mail.messages,email)
        return {"message":"Firstmail подтвердил доступ к входящим выбранного ящика."}

    @app.post("/api/preview")
    async def preview(request:Request):
        from store import parse_order
        d = await payload(request)
        try:
            ecol,pcol = int(d.get("email_col",1))-1,int(d.get("pass_col",2))-1
        except (ValueError,TypeError):
            raise Problem("Укажите номера столбцов от 1 до 64.") from None
        rows, result = parse_order(str(d.get("text","")),d.get("sep","auto"),ecol,pcol,
                                   d.get("header") is True,store.known())
        for token,(until,_) in list(previews.items()):
            if until < time.monotonic():
                previews.pop(token,None)
        if len(previews)>=5:
            previews.pop(next(iter(previews)))
        token = secrets.token_urlsafe(24)
        # Keep only DPAPI ciphertext even while the preview is waiting for confirmation.
        from vault import transform
        previews[token]=(time.monotonic()+600,transform(json.dumps(rows).encode(),False))
        return {**result,"preview":token}

    @app.post("/api/import")
    async def do_import(request:Request):
        from vault import transform
        token = str((await payload(request)).get("preview",""))
        item = previews.get(token)
        if not item or item[0]<time.monotonic():
            raise Problem("Время предпросмотра истекло. Прочитайте файл ещё раз.")
        rows = json.loads(transform(item[1],True))
        n = store.add(rows)
        return {"count":n,"message":f"Импортировано адресов: {n}."}

    @app.post("/api/jobs")
    async def create(request:Request):
        d = await payload(request)
        nonce=str(d.get("token",""))
        if len(nonce)!=32 or not all(c in "0123456789abcdef" for c in nonce):
            raise Problem("Обновите главную страницу и повторите попытку.")
        jid,new = store.reserve(nonce)
        assistant.send(jid,"start" if new else "focus")
        return {"location":"/jobs/"+jid}

    @app.post("/api/jobs/{jid}/keepass")
    async def keepass(request:Request,jid:str):
        body = await payload(request)
        filename, encrypted = await run_in_threadpool(export_pair,store,jid,body.get("master"))
        return Response(encrypted,media_type="application/x-keepass2",
                        headers={"Content-Disposition":f'attachment; filename="{filename}"'})

    @app.post("/api/jobs/{jid}/{cmd}")
    async def action(request:Request,jid:str,cmd:str):
        j = store.job(jid)
        if cmd=="profile-value":
            data=await payload(request)
            store.supply_field(jid,data.get("field"),data.get("value"))
            return {"message":"Значение сохранено. Помощник проверяет текущую форму."}
        if cmd == "rename":
            store.change_choice(jid,name=str((await payload(request)).get("name","")))
        elif cmd == "reassign":
            store.change_choice(jid,reserve=str((await payload(request)).get("reserve","")))
            cmd = "rename"
        elif cmd == "passwordless":
            with store.db(True) as c:
                updated=c.execute("""UPDATE jobs SET pwd_state='passwordless',updated=? WHERE id=?
                                     AND phase!='signup' AND actual_outlook IS NOT NULL AND pwd_state='unknown'""",
                                  (time.time(),jid))
                if updated.rowcount!=1:
                    raise Problem("Отметка доступна для созданного ящика с неизвестным способом входа.")
            return {"message":"Вы отметили, что регистрация прошла без пароля."}
        elif cmd not in {"focus","check","verify","link","restart_signup","security","masked"}:
            raise Problem("Неизвестное действие.")
        if cmd=="link" and j["phase"] != "created":
            raise Problem("Сначала подтвердите основной адрес Outlook.")
        assistant.send(jid,cmd)
        return {"message":"Команда передана помощнику."}

    return app

