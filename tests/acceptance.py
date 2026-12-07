"""Windows UI acceptance test. All providers and data are isolated on loopback."""
import asyncio
import html
import hashlib
import multiprocessing
import secrets
import json
import os
import socket
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from urllib.request import urlopen
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from playwright.sync_api import BrowserType, Page, expect, sync_playwright
from pykeepass import PyKeePass
from pykeepass.exceptions import CredentialsError

from app import create_app
from browser import CHECK, CREATED, DELIVERED, MASKED, OTP, SIGN_IN, TAKEN, UNKNOWN, WAIT, WRONG, Sites, browser_options
from mail import Firstmail
from passwords import PASSWORD_BUTTON, PASSWORD_DELAY, PASSWORD_ERROR
from store import Store


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]


@contextmanager
def serve(app, number):
    server=uvicorn.Server(uvicorn.Config(app,host="127.0.0.1",port=number,access_log=False,log_level="critical"))
    thread=threading.Thread(target=server.run,daemon=True)
    thread.start()
    until=time.monotonic()+15
    while not server.started and time.monotonic()<until:
        time.sleep(.1)
    assert server.started, "Local test server failed to start"
    try:
        yield
    finally:
        server.should_exit=True
        thread.join(35)
        assert not thread.is_alive(), "Test server did not stop"


class LocalSites(Sites):
    def kind(self,url):
        u=urlsplit(url)
        if u.netloc!=urlsplit(self.signup).netloc or u.scheme!="http":
            return ""
        if u.path.startswith("/signup"): return "signup"
        if u.path.startswith("/mail"): return "inbox"
        if u.path.startswith("/proofs/"): return "security"
        if u.path.startswith("/signin"): return "signin"
        return ""


class Providers:
    def __init__(self):
        self.api=FastAPI()
        self.new=False
        self.completed=False
        self.sender_calls=[]
        self.first_name=""
        self.chosen=""
        self.masked=False
        self.reject_password=False
        self.received_hash=None
        self.password_posts=0
        self.spa=False
        self.button_disabled=False
        self.release_rejection=threading.Event()
        self.rejected_hash=None
        self.birth_received=False
        self.passwordless=False
        self.old_date=(datetime.now(timezone.utc)-timedelta(days=2)).isoformat()
        self.sent_date=None
        self.routes()

    def routes(self):
        api=self.api

        @api.post("/api/v1/email/messages")
        async def messages(r:Request):
            d=await r.json()
            assert d["folder"]=="INBOX" and d["limit"]>0
            self.sender_calls.append(d["email"])
            if r.headers.get("X-API-KEY")!="test-key" or d["password"]!="test-value":
                return JSONResponse({"success":False},401)
            old={"from":"Microsoft <account-security-noreply@accountprotection.microsoft.com>",
                 "subject":"Проверка","date":self.old_date,"body_text":"TEST-PRIVATE-CONTENT"}
            items=[old]
            if self.new: items.insert(0,{**old,"date":self.sent_date,"subject":"Новое письмо"})
            return {"success":True,"data":{"messages":items}}

        @api.get("/signup",response_class=HTMLResponse)
        def signup():
            return """<form action="/signup/name"><input name="email">
            <button type="button" id="domainDropdownId">@outlook.com</button><button>Далее</button></form>"""

        @api.get("/signup/name",response_class=HTMLResponse)
        def name(email:str):
            if email in {"chosen","also-taken"}:
                return "<p>Это имя уже занято</p>"
            self.chosen=email+"@outlook.com"
            if self.passwordless:
                return """<h1>Учётная запись создана без пароля</h1>
                <form method="post" action="/finish"><button>Открыть почту</button></form>"""
            return password_form()

        def password_form(error=""):
            markup=f"""<h1>Создайте пароль</h1><p role="alert">{error}</p>
            <form method="post" action="/signup/password">
            <input id="PasswordInput" autocomplete="new-password" type="password" name="new">
            <input autocomplete="new-password" type="password" name="repeat">
            <button {'disabled' if self.button_disabled else ''}>Далее</button></form>"""
            if not self.spa:
                return markup
            return "<main>"+markup+"</main>"+"""<script>
            const form=document.querySelector('form');
            form.addEventListener('submit',async e=>{
              e.preventDefault();
              const response=await fetch(form.action,{method:'POST',body:new URLSearchParams(new FormData(form))});
              const next=new DOMParser().parseFromString(await response.text(),'text/html');
              const error=next.querySelector('[role=alert]')?.textContent;
              if(error) document.querySelector('[role=alert]').textContent=error;
              else document.querySelector('main').replaceChildren(...next.body.childNodes);
            });
            </script>"""

        @api.post("/signup/password",response_class=HTMLResponse)
        async def submit_password(r:Request):
            fields=parse_qs((await r.body()).decode())
            assert fields["new"]==fields["repeat"]
            self.password_posts+=1
            if self.reject_password:
                self.reject_password=False
                self.rejected_hash=hashlib.sha256(fields["new"][0].encode()).digest()
                assert await asyncio.to_thread(self.release_rejection.wait,60)
                return password_form("Пароль должен содержать минимум 26 символов и специальный знак.")
            self.received_hash=hashlib.sha256(fields["new"][0].encode()).digest()
            return """<form action="/signup/challenge"><input name="FirstName" id="FirstName">
            <input id="LastName" name="LastName"><button>Далее</button></form>"""

        @api.get("/signup/challenge",response_class=HTMLResponse)
        def challenge(FirstName:str,LastName:str):
            self.first_name=FirstName+" "+LastName
            if self.spa:
                return """<h1>Проверка: вы человек?</h1><iframe title="captcha fixture" src="about:blank"></iframe>
                <a target="_blank" href="/help">Справка</a>
                <form action="/signup/code"><button>Завершить локальный этап</button></form>"""
            return """<h1>Проверка: вы человек?</h1><iframe title="captcha fixture" src="about:blank"></iframe>
            <form method="post" action="/finish"><button>Завершить локальный этап</button></form>"""

        @api.get("/help",response_class=HTMLResponse)
        def help_page():
            return "<h1>Справка</h1>"

        @api.get("/signup/code",response_class=HTMLResponse)
        def manual_code():
            return """<input autocomplete="one-time-code"><form action="/signup/extra">
            <button>Завершить проверку кода</button></form>"""

        @api.get("/signup/extra",response_class=HTMLResponse)
        def unrecognized():
            return '<form action="/signup/birthday"><button>Перейти к дате рождения</button></form>'

        @api.get("/signup/birthday",response_class=HTMLResponse)
        def birthday():
            return """<form action="/signup/after-check"><input id="BirthDay" name="day">
            <select id="BirthMonth" name="month"><option value="5">Май</option></select>
            <input id="BirthYear" name="year"><button>Продолжить</button></form>"""

        @api.get("/signup/after-check",response_class=HTMLResponse)
        def after_check(day:str,month:str,year:str):
            assert (day,month,year)==("14","5","1992")
            self.birth_received=True
            return finish()

        @api.post("/finish",response_class=HTMLResponse)
        def finish():
            result=HTMLResponse("<script>location.replace('/mail')</script>")
            result.set_cookie("account",self.chosen,max_age=3600)
            return result

        @api.get("/signin",response_class=HTMLResponse)
        def signin():
            return '<h1>Вход в тестовый аккаунт</h1><form action="/finish" method="post"><button>Войти</button></form>'

        def identity(r):
            address=html.escape(r.cookies.get("account",""))
            return f'<span id="mectrl_currentAccount_secondary">{address}</span>'

        @api.get("/mail",response_class=HTMLResponse)
        def inbox(r:Request):
            if not r.cookies.get("account"):
                return "<script>location.replace('/signin')</script>"
            return identity(r)+"<h1>Входящие</h1>"

        @api.get("/proofs/manage/additional",response_class=HTMLResponse)
        def security(r:Request):
            proof="existing@example.org"
            if self.completed:
                proof+=" "+("f***t@jadeplasmamail.com" if self.masked else "first@jadeplasmamail.com")
            return identity(r)+f'<div id="idDivProofList">{proof}</div><a href="/proofs/add">Добавить почту</a>'

        @api.get("/proofs/add",response_class=HTMLResponse)
        def add(r:Request):
            return identity(r)+"""<h1>Добавление почты</h1><form action="/proofs/code">
            <input name="EmailAddress" id="EmailAddress"><button>Запросить код</button></form>"""

        @api.get("/proofs/code",response_class=HTMLResponse)
        def code(r:Request,EmailAddress:str):
            assert EmailAddress=="first@jadeplasmamail.com"
            return identity(r)+"""<input autocomplete="one-time-code"><form method="post" action="/proofs/confirm">
            <button>Подтвердить локальный способ</button></form>"""

        @api.post("/proofs/confirm",response_class=HTMLResponse)
        def confirmed():
            self.completed=True
            return "<script>location.replace('/proofs/manage/additional')</script>"


def connect(pw,number):
    url=f"http://127.0.0.1:{number}"
    until=time.monotonic()+22
    while time.monotonic()<until:
        try:
            with urlopen(url+"/json/version",timeout=.4):
                return pw.chromium.connect_over_cdp(url)
        except OSError:
            time.sleep(.2)
    raise AssertionError("The application's visible Chromium did not start")


def app_process(root,local,app_port,debug_port,ready,stop):
    sites=LocalSites(local+"/signup",local+"/mail",local+"/proofs/manage/additional")
    class LocalFirstmail(Firstmail):
        endpoint=local+"/api/v1/email/messages"
    launch=BrowserType.launch_persistent_context

    def instrument(browser_type,user_data_dir,**kwargs):
        # Exposed only by this test, only for the isolated provider browser.
        kwargs["args"]=[*kwargs.get("args",[]),f"--remote-debugging-port={debug_port}"]
        return launch(browser_type,user_data_dir,**kwargs)

    bring_to_front=Page.bring_to_front

    def observe_focus(page):
        bring_to_front(page)
        # CDP sessions can emulate focus even on background targets. Mark the precise
        # document on which the application's real activation call completed.
        if page.url.startswith(local+"/"):
            page.evaluate("window.focusRequests=(window.focusRequests||0)+1")

    with patch.object(BrowserType,"launch_persistent_context",instrument), patch.object(Page,"bring_to_front",observe_focus):
        with serve(create_app(root,sites,LocalFirstmail,interval=.8),app_port):
            ready.set()
            stop.wait()


@contextmanager
def running_application(root,local,app_port,debug_port):
    ctx=multiprocessing.get_context("spawn")
    ready,stop=ctx.Event(),ctx.Event()
    child=ctx.Process(target=app_process,args=(root,local,app_port,debug_port,ready,stop))
    child.start()
    try:
        assert ready.wait(45), "Application process failed to start"
        yield child.pid
    finally:
        stop.set()
        child.join(40)
        if child.is_alive():
            child.terminate()
            child.join(10)
            raise AssertionError("Application process failed to stop")
        assert child.exitcode==0


def run():
    api_port,app_port,debug_port=port(),port(),port()
    local=f"http://127.0.0.1:{api_port}"
    desk=f"http://127.0.0.1:{app_port}"
    prov=Providers()
    with tempfile.TemporaryDirectory(prefix="postadesk-test-") as temp, serve(prov.api,api_port),sync_playwright() as pw:
        appdir=Path(temp)/"data"
        def new_app(root=appdir):
            return running_application(root,local,app_port,debug_port)
        client=pw.chromium.launch(headless=False,args=["--disable-crashpad-for-testing"],**browser_options(pw))
        page=client.new_page(viewport={"width":1400,"height":920},locale="ru-RU")
        page.set_default_timeout(16000)
        def click(text):
            page.get_by_role("button",name=text,exact=True).click()
        def stage(text):
            expect(page.locator("#job-note")).to_have_text(text,timeout=20000)

        # A first-choice match, including an explicit passwordless outcome.
        free_root=Path(temp)/"first-choice"
        free_store=Store(free_root)
        free_store.vault.put(free_store.key_ref,"test-key")
        free_store.add([("free67@jadeplasmamail.com","test-value")])
        prov.passwordless=True
        with new_app(free_root):
            page.goto(desk)
            click("Создать почту")
            page.wait_for_url("**/jobs/*")
            free_id=page.url.rpartition("/")[2]
            free_browser=connect(pw,debug_port)
            free_ms=free_browser.contexts[0].pages[0]
            free_ms.get_by_role("button",name="Открыть почту").wait_for()
            deadline=time.monotonic()+15
            while free_store.job(free_id)["pwd_state"]!="no_password_seen" and time.monotonic()<deadline:
                time.sleep(.1)
            free_ms.get_by_role("button",name="Открыть почту").click()
            expect(page.get_by_text("Регистрация прошла без пароля.",exact=True)).to_be_visible(timeout=15000)
            assert free_store.job(free_id)["actual_outlook"]=="free67@outlook.com"
            assert not page.locator("#keepass").count()
            print("PASS matching first choice and confirmed passwordless registration",flush=True)
        prov.passwordless=False
        matching_root=Path(temp)/"matching-password"
        matching=Store(matching_root)
        matching.vault.put(matching.key_ref,"test-key")
        matching.vault.put(matching.profile_ref,json.dumps({"first":"Имя","last":"Тест"}))
        matching.add([("example67@jadeplasmamail.com","test-value")])
        prov.button_disabled=True
        with new_app(matching_root):
            page.goto(desk)
            click("Создать почту")
            matching_ms=connect(pw,debug_port).contexts[0].pages[0]
            stage(PASSWORD_BUTTON)
            before_reload=matching.jobs()[0]["pwd_ref"]
            matching_ms.reload()
            matching_ms.wait_for_function("""[...document.querySelectorAll('input[type=password]')].filter(
                e=>e.value.length===24).length===2""")
            assert matching.jobs()[0]["pwd_ref"]==before_reload and prov.password_posts==0
            matching_ms.locator("form button").evaluate("button=>button.disabled=false")
            prov.button_disabled=False
            stage(CHECK)
            assert prov.password_posts==1
            matching_ms.get_by_role("button",name="Завершить локальный этап").click()
            expect(page.locator("#keepass")).to_be_visible(timeout=16000)
            created=matching.jobs()[0]
            assert created["actual_outlook"]=="example67@outlook.com"
            assert created["reserve"]=="example67@jadeplasmamail.com"
            default_password=matching.vault.get(created["pwd_ref"])
            assert len(default_password)==24 and hashlib.sha256(default_password.encode()).digest()==prov.received_hash
            print("PASS first-choice Outlook accepted the generated 24-character password",flush=True)
        with new_app() as original_pid:
            page.goto(desk)
            click("Создать почту")
            expect(page.locator(".feedback")).to_contain_text("Свободных адресов Firstmail нет")
            page.get_by_role("link",name="Настройки",exact=True).click()
            def key(value):
                page.get_by_label("API-ключ",exact=True).fill(value)
                click("Сохранить ключ")
                expect(page.locator('form[data-endpoint="/api/key"] .feedback')).to_contain_text("сохранён")
            key("test-bad")
            order=("note|pass|mail\nx|test-value|chosen@jadeplasmamail.com\n"
                   "x|other-pass|chosen@jadeplasmamail.com\ninvalid\nx|test-value|first@jadeplasmamail.com")
            page.locator("#order").set_input_files({"name":"order.txt","mimeType":"text/plain","buffer":order.encode()})
            page.locator("#sep").select_option("pipe")
            page.locator("#email-col").fill("3")
            page.locator("#header-row").check()
            click("Предпросмотр")
            expect(page.locator("#preview-count")).to_have_text("Распознано: 3 · К импорту: 2 · Дубликатов: 1")
            expect(page.locator("#preview-errors")).to_contain_text("строки: 4")
            assert "test-value" not in page.locator("#preview").inner_text()
            click("Импортировать распознанные")
            page.locator('form[data-endpoint="/api/test-mail"] select').select_option("first@jadeplasmamail.com")
            click("Проверить доступ")
            expect(page.locator('form[data-endpoint="/api/test-mail"] .feedback')).to_contain_text("отклонил авторизацию")
            key("test-key")
            click("Проверить доступ")
            expect(page.locator('form[data-endpoint="/api/test-mail"] .feedback')).to_contain_text("подтвердил доступ")
            page.locator('[name=first]').fill("Имя")
            page.locator('[name=birth]').fill("1992-05-14")
            click("Сохранить профиль")
            expect(page.locator('form[data-endpoint="/api/profile"] .feedback')).to_contain_text("сохранён")
            page.get_by_role("link",name="Обзор",exact=True).click()
            page.get_by_role("button",name="Создать почту").dblclick()
            page.wait_for_url("**/jobs/*")
            jid=page.url.rpartition("/")[2]
            stage(TAKEN)
            assert Store(appdir).job(jid)["outlook"]=="chosen@outlook.com"
            page.locator("#rename input").fill("also-taken")
            click("Выбрать имя")
            expect(page.locator("dd").first).to_have_text("also-taken@outlook.com")
            stage(TAKEN)
            page.locator("#reassign select").select_option("first@jadeplasmamail.com")
            prov.spa=True
            prov.reject_password=True
            click("Заменить Firstmail")
            stage(PASSWORD_DELAY)
            db=Store(appdir)
            assert page.url.endswith(jid) and db.free_addresses()==["chosen@jadeplasmamail.com"]
            assert db.job(jid)["outlook"]=="first@outlook.com"
            driver=connect(pw,debug_port)
            ms=driver.contexts[0].pages[0]
            ref=db.job(jid)["pwd_ref"]
            first_password=db.vault.get(ref)
            assert prov.password_posts==2 and hashlib.sha256(first_password.encode()).digest()==prov.rejected_hash
            assert len(first_password)==24 and first_password.isalnum() and first_password.isascii()
            assert any(c.isupper() for c in first_password) and any(c.islower() for c in first_password) and any(c.isdigit() for c in first_password)
            password_url=ms.url
            page.goto(desk)
            click("Создать почту")
            page.wait_for_url("**/jobs/"+jid)
            page.reload()
            stage(PASSWORD_DELAY)
            assert first_password!=default_password
            assert db.job(jid)["pwd_ref"]==ref and not page.locator("#keepass").count()
            ms.locator("[role=alert]").evaluate("e=>e.textContent='Временная ошибка сервиса'")
            stage(PASSWORD_ERROR)
            assert db.job(jid)["pwd_ref"]==ref and prov.password_posts==2
            prov.release_rejection.set()
            expect(page.locator("#profile-value")).to_be_visible(timeout=16000)
            assert ms.url==password_url and ms.locator("#LastName").is_visible()
            accepted_ref=db.job(jid)["pwd_ref"]
            corrected=db.vault.get(accepted_ref)
            assert accepted_ref!=ref and len(corrected)==26 and not corrected.isalnum()
            assert hashlib.sha256(corrected.encode()).digest()==prov.received_hash and prov.password_posts==3
            assert page.locator("#profile-value input:visible").count()==1
            page.get_by_label("Фамилия",exact=True).fill("Тест")
            click("Сохранить и продолжить")
            stage(CHECK)
            print("PASS password | delayed response, one submit per candidate, explicit rejection, same-URL next form",flush=True)
            assert prov.first_name=="Имя Тест" and db.job(jid)["pwd_state"]=="advanced"
            assert ms.url.startswith(local+"/signup/challenge")
            ms.evaluate("window.sameWindowMarker='original'")
            with driver.contexts[0].expect_page() as opened_help:
                ms.get_by_role("link",name="Справка").click()
            help_page=opened_help.value
            help_page.wait_for_url("**/help")
            help_page.bring_to_front()
            focus_count=ms.evaluate("window.focusRequests||0")
            page.bring_to_front()
            click("Продолжить в Microsoft")
            ms.wait_for_function("n=>window.focusRequests>n",arg=focus_count,timeout=10000)
            assert ms.evaluate("window.sameWindowMarker")=="original"
            assert not help_page.evaluate("window.focusRequests")
            help_page.close()
            ms.get_by_role("button",name="Завершить локальный этап").click()
            stage(OTP)
            ms.get_by_role("button",name="Завершить проверку кода").click()
            stage(UNKNOWN)
            ms.get_by_role("button",name="Перейти к дате рождения").click()
            expect(page.get_by_role("button",name="Привязать резервную почту")).to_be_visible(timeout=16000)
            assert prov.birth_received and prov.password_posts==3
            print("PASS handoff | CAPTCHA, code, unknown screen, automatic profile step after manual action",flush=True)
            jobs=Store(appdir).jobs()
            assert len(jobs)==1 and jobs[0]["reserve"]=="first@jadeplasmamail.com" and jobs[0]["phase"]=="created"
            assert jobs[0]["pwd_state"]=="accepted"
            print("PASS import, invalid key, empty stock, double click, taken name, autofill, challenge and same window",flush=True)
        with new_app() as resumed_pid:
            assert original_pid!=resumed_pid
            page.goto(desk+"/mailboxes")
            page.get_by_role("link",name="Продолжить",exact=True).click()
            expect(page.get_by_role("button",name="Привязать резервную почту")).to_be_visible()
            driver=connect(pw,debug_port)
            ctx=driver.contexts[0]
            ms=ctx.pages[0]
            ms.locator("#mectrl_currentAccount_secondary").or_(ms.get_by_role("button",name="Войти")).first.wait_for(timeout=16000)
            if urlsplit(ms.url).path=="/signin":
                stage(SIGN_IN)
                ms.get_by_role("button",name="Войти").click()
                ms.wait_for_url("**/mail")
            assert page.url.endswith(jid)
            master=secrets.token_urlsafe(32)
            page.locator("#keepass input").fill(master)
            with page.expect_download() as downloading:
                click("Скачать для KeePass")
            download=downloading.value
            assert download.suggested_filename=="first@outlook.com.kdbx"
            exported=Path(temp)/download.suggested_filename
            download.save_as(exported)
            reopened=PyKeePass(exported,password=master)
            assert len(reopened.entries)==1
            entry=reopened.entries[0]
            assert entry.username=="first@outlook.com"
            assert entry.custom_properties=={"Резервная почта":"first@jadeplasmamail.com"}
            assert hashlib.sha256(entry.password.encode()).digest()==prov.received_hash
            assert master.encode() not in exported.read_bytes() and entry.password.encode() not in exported.read_bytes()
            assert all(value not in reopened.xml().decode() for value in ("test-key","test-value",master))
            try:
                PyKeePass(exported,password="incorrect-master")
            except CredentialsError:
                pass
            else:
                raise AssertionError("Wrong master password opened the database")
            print("PASS downloaded KDBX reopened: one exact pair and the provider-accepted password",flush=True)
            # Change identity in the mock browser. Consent must not open the security form.
            ctx.add_cookies([{"name":"account","value":"other@outlook.com","url":local}])
            ms.goto(local+"/mail")
            expect(ms.locator("#mectrl_currentAccount_secondary")).to_have_text("other@outlook.com")
            stage(WRONG)
            click("Привязать резервную почту")
            time.sleep(1)
            assert Store(appdir).job(jid)["phase"]=="created"
            ctx.clear_cookies()
            ms.reload()
            stage(SIGN_IN)
            ms.get_by_role("button",name="Войти").click()
            ms.wait_for_url("**/mail")
            expect(ms.locator("#mectrl_currentAccount_secondary")).to_have_text("first@outlook.com")
            stage(CREATED)
            click("Привязать резервную почту")
            until=time.monotonic()+15
            while time.monotonic()<until and Store(appdir).job(jid)["phase"]!="linking":
                time.sleep(.25)
            assert Store(appdir).job(jid)["phase"]=="linking", Store(appdir).job(jid)["note"]
            ms.get_by_role("link",name="Добавить почту").click()
            expect(ms.locator("#EmailAddress")).to_have_value("first@jadeplasmamail.com",timeout=12000)
            ms.get_by_role("button",name="Запросить код").click()
            stage(WAIT)
            assert Store(appdir).job(jid)["mail_seen"]==0
            prov.sent_date=datetime.now(timezone.utc).isoformat()
            prov.new=True
            stage(DELIVERED)
            assert Store(appdir).job(jid)["phase"]=="linking"
            prov.masked=True
            ms.get_by_role("button",name="Подтвердить локальный способ").click()
            stage(MASKED)
            click("Сверил новый адрес в списке Microsoft")
            expect(page.get_by_role("button",name="Открыть Outlook")).to_be_visible(timeout=16000)
            click("Открыть Outlook")
            ms.wait_for_url("**/mail")
            assert len(Store(appdir).jobs())==1 and set(prov.sender_calls)=={"first@jadeplasmamail.com"}
            for file in list(appdir.glob("postadesk.sqlite3*"))+list((appdir/"vault").iterdir()):
                data=file.read_bytes()
                assert all(x not in data for x in [b"test-value",b"test-key",b"TEST-PRIVATE-CONTENT"])
            print("PASS restart, same pair, wrong account, expired session, old and delayed mail, confirmed masked proof, open Outlook",flush=True)
        client.close()


if __name__=="__main__":
    run()

