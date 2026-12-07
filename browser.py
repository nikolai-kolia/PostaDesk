"""A single attended browser workspace. Persistent Chromium directories are per job."""
import json
import os
import queue
import re
import threading
import time
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Error as BrowserError, sync_playwright

from mail import arrived, fingerprint
from passwords import ERROR, PASSWORD_ERROR, RegistrationPasswords
from store import PROFILE_FIELDS, Problem, TAKEN

SIGN_IN = "Войдите в Microsoft под адресом этой заявки. Затем откройте меню профиля."
UNKNOWN = "Экран не распознан. Нажмите «Продолжить в Microsoft» и выполните показанный шаг."
LOADING = "Ожидаем загрузку следующего экрана."
CHECK = "Microsoft просит пройти проверку CAPTCHA. Выполните её в открытом окне."
OTP = "Microsoft просит код подтверждения. Введите его в открытом окне Microsoft."
IDENTIFY = "Microsoft просит подтвердить личность. Продолжите в открытом окне Microsoft."
CREATED = "Microsoft подтвердил выбранный адрес Outlook. Можно привязать резервную почту."
WAIT = "Microsoft запрашивает код. Ожидаем новое письмо в закреплённом ящике."
DELIVERED = "Новое письмо Microsoft поступило. Прочитайте его в Firstmail и введите код в окне Microsoft."
MASKED = "Microsoft показывает новый замаскированный адрес. Сверьте его в списке способов и подтвердите."
WRONG = "В окне открыт другой аккаунт. Войдите под адресом этой заявки."
EMAIL_RX = re.compile(r"[\w.+*-]+@[\w.*-]+\.[a-z]{2,}", re.I)
IDENTITY = ("#mectrl_currentAccount_secondary,#mectrl_currentAccount_email,"
            "#mectrl_currentAccount_username,#idMeControlCurrentAccountSecondary,"
            "#O365_MainLink_Me,#O365_MeFlexPane_ButtonID,#mectrl_main_trigger,"
            "#accountMenuButton,#idA_AccountDisplayName")
PROOFS = ("#idDivProofList,#idProofList,#proofList,[data-testid='proof-list'],"
          "[aria-label='Ways to prove who you are'],[aria-label='Способы подтверждения личности']")
CODE = ("input[autocomplete=one-time-code],#iOttText,#idTxtBx_SAOTCC_OTC,"
        "input[name=otc],input[name=iOttText],input[name=otcCode],input[name=VerificationCode],"
        "input[data-testid=codeInput],input[id^=codeEntry-]")
PASSWORD = "input[type=password],input[autocomplete=new-password],input[autocomplete=current-password]"


@dataclass(frozen=True)
class Sites:
    # "Создать бесплатную учетную запись" on Microsoft's Outlook product page.
    signup: str = "https://go.microsoft.com/fwlink/p/?linkid=2125440&clcid=0x419"
    inbox: str = "https://outlook.live.com/mail/0/"
    security: str = "https://account.live.com/proofs/manage/additional"

    def kind(self, url):
        u = urlsplit(url)
        if u.scheme != "https" or u.port not in (443,None):
            return ""
        host, path = u.hostname, u.path.lower()
        if host == "signup.live.com" and (path=="/signup" or path.startswith("/signup/")):
            return "signup"
        if host in {"outlook.live.com","outlook.cloud.microsoft"} and path.startswith("/mail"):
            return "inbox"
        if host == "account.live.com" and path.startswith("/proofs/"):
            return "security"
        if host == "account.live.com" and path.startswith("/identity/"):
            return "verify"
        if host == "account.microsoft.com" and path.startswith("/security"):
            return "security"
        if host == "login.live.com" or host == "login.microsoftonline.com":
            return "signin"
        return ""


def visible(page, selector):
    loc = page.locator(selector).filter(visible=True)
    return loc.first if loc.count() else None


def account(page):
    # Read only provider account controls. Never infer identity from message content.
    nodes = page.locator(IDENTITY).filter(visible=True)
    emails = set()
    for node in nodes.all()[:12]:
        for value in (node.inner_text(),node.get_attribute("aria-label"),node.get_attribute("title")):
            emails.update(EMAIL_RX.findall((value or "").lower()))
    return next(iter(emails)) if len(emails) == 1 else None


def personal_prompt(page,kind):
    if not kind:
        return None
    heading=page.get_by_role("heading")
    if visible(page,"iframe[src*='arkoselabs'],iframe[src*='funcaptcha'],iframe[title*='challenge' i],"
                    "iframe[title*='captcha' i],iframe[src*='challenge'],#enforcementFrame") or heading.filter(
                    has_text=re.compile(r"robot|робот|prove you.re human|провер.*человек",re.I)).filter(visible=True).count():
        return CHECK
    if visible(page,CODE):
        return OTP
    if kind=="verify" or heading.filter(has_text=re.compile(
        r"verify your identity|подтвердите (?:свою |вашу )?личность",re.I)).filter(visible=True).count():
        return IDENTIFY
    return None


def proof_addresses(page):
    root = visible(page, PROOFS)
    if not root:
        # Some Microsoft versions expose the list as a named region/group.
        root = page.get_by_role("region", name=re.compile("ways to prove|способы подтверждения",re.I)).first
        if not root.count() or not root.is_visible():
            heading = page.get_by_role("heading",name=re.compile(
                r"^(ways to prove who you are|способы подтверждения (вашей )?личности)$",re.I)).filter(visible=True)
            if heading.count() != 1:
                return None
            # Only the list belonging to the actual heading, never addresses elsewhere on the page.
            root = heading.locator("xpath=following-sibling::*[1]").first
            if not root.count() or not root.is_visible():
                return None
    if root.locator("input:visible").count():
        return None
    text = root.inner_text().lower()
    if re.search(r"pending|unverified|не подтвержд|ожидает подтверждения",text):
        return None
    return set(EMAIL_RX.findall(text))


def mask_matches(masked, target):
    if "*" not in masked or masked.count("@") != 1:
        return False
    local, domain = masked.split("@")
    if len(local.replace("*","")) < 1 or domain != target.partition("@")[2]:
        return False
    pattern = re.sub(r"(?:\\\*)+", "[^@]+", re.escape(masked))
    return bool(re.fullmatch(pattern, target, re.I))


def browser_options(pw):
    if Path(pw.chromium.executable_path).exists():
        return {}
    raise Problem("Chromium не установлен. Выполните команду установки браузера из README.")


class Assistant:
    def __init__(self, store, mail, sites=None, interval=15):
        self.store, self.mail, self.sites = store, mail, sites or Sites()
        self.passwords = RegistrationPasswords(store,self.sites)
        self.interval = interval
        self.commands = queue.Queue()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.active = None
        self.context = self.page = self.pw = None
        self.parked = {}
        self.popups = {}
        self.parents = {}
        self.last_step = None
        self.ordinary_started = 0
        self.unknown_screen = None
        self.next_mail = 0
        self.stop = threading.Event()

    def start(self):
        self.thread.start()

    def close(self):
        self.stop.set()
        self.commands.put((None,None))
        self.thread.join(timeout=24)

    def send(self,jid,cmd):
        self.commands.put((jid,cmd))

    def note(self,j,text):
        if text not in (UNKNOWN,LOADING):
            self.unknown_screen=None
        if j["note"] != text or j["needed_field"]:
            self.store.update(j["id"],note=text,needed_field=None)

    def unknown(self,j):
        key=(j["id"],self.page,self.page.url)
        now=time.monotonic()
        if not self.unknown_screen or self.unknown_screen[0]!=key:
            self.unknown_screen=(key,now)
        settled=now-self.unknown_screen[1]>=2
        self.note(j,UNKNOWN if settled else LOADING)
        return settled

    def _run(self):
        try:
            while not self.stop.is_set():
                jid = None
                try:
                    try:
                        jid, cmd = self.commands.get(timeout=0.85)
                    except queue.Empty:
                        if self.active:
                            self.inspect(self.store.job(self.active))
                        continue
                    if jid:
                        self.command(jid,cmd)
                except Problem as ex:
                    if jid or self.active:
                        self.note(self.store.job(jid or self.active), str(ex))
                except Exception:
                    if jid or self.active:
                        self.note(self.store.job(jid or self.active),
                                  "Не удалось прочитать окно. Нажмите «Продолжить в Microsoft», чтобы повторить.")
        finally:
            self.retire()
            for context, _, _ in self.parked.values():
                try:
                    context.close()
                except BrowserError:
                    pass
            if self.pw:
                self.pw.stop()

    def retire(self):
        if self.context:
            try:
                self.context.close()
            except BrowserError:
                pass
        self.active = self.context = self.page = self.last_step = None

    def open(self, j):
        if self.active == j["id"] and self.context and self.context.pages:
            return False
        if self.active and self.active != j["id"] and self.context and self.context.pages:
            self.parked[self.active] = (self.context,self.page,self.last_step)
            self.active = self.context = self.page = self.last_step = None
        else:
            self.retire()
        saved = self.parked.pop(j["id"],None)
        if saved and saved[0].pages:
            self.context,self.page,self.last_step = saved
            self.active = j["id"]
            self.next_mail = 0
            return False
        if not self.pw:
            self.pw = sync_playwright().start()
        path = self.store.root / "profiles" / j["id"]
        opts = browser_options(self.pw)
        self.context = self.pw.chromium.launch_persistent_context(
            str(path),headless=False,locale="ru-RU",accept_downloads=False,
            no_viewport=True,timeout=20000,args=["--disable-crashpad-for-testing"],env={k:v for k,v in os.environ.items()
                if k not in {"DEBUG","PWDEBUG","DEBUG_FILE"}}, **opts)
        self.context.set_default_timeout(1200)
        self.passwords.attach(self.context,j["id"])
        self.passwords.interrupt(j)
        self.active = j["id"]
        self.page = self.context.pages[0] if self.context.pages else self.context.new_page()
        self.context.on("page", lambda page: self.new_page(j["id"],page))
        self.next_mail = 0
        if j["phase"] == "linking":
            dest = self.sites.security
        elif j["phase"] != "signup" or j["opened"]:
            dest = self.sites.inbox
        else:
            dest = self.sites.signup
        self.navigate(dest)
        self.store.update(j["id"],opened=1)
        return True

    def new_page(self,jid,page):
        self.popups.setdefault(jid,[]).append(page)

    def select_page(self,j):
        if not self.context or not self.context.pages:
            return
        current=self.page
        while current and current.is_closed():
            current=self.parents.pop(current,None)
        if not current:
            current=self.context.pages[0]
        pending=self.popups.get(j["id"],[])
        for popup in pending[:]:
            if popup.is_closed() or popup==current:
                pending.remove(popup)
                continue
            kind=self.sites.kind(popup.url)
            if not kind:
                continue
            # A help tab must not displace a live verification window.
            if (personal_prompt(popup,kind) or
                (kind=="inbox" and account(popup)==j["outlook"]) or
                (popup.opener()==current and not personal_prompt(current,self.sites.kind(current.url)))):
                self.parents[popup]=current
                current=popup
                pending.remove(popup)
        if self.page!=current:
            self.page=current
            self.last_step=None

    def navigate(self,url):
        self.last_step = None
        self.page.goto(url, wait_until="commit", timeout=20000)

    def focus(self):
        # Activating a tab alone may leave its containing Windows window minimized.
        session=None
        try:
            session=self.context.new_cdp_session(self.page)
            window=session.send("Browser.getWindowForTarget")
            if window["bounds"].get("windowState")=="minimized":
                session.send("Browser.setWindowBounds",{"windowId":window["windowId"],
                                                       "bounds":{"windowState":"normal"}})
        except BrowserError:
            pass
        finally:
            if session:
                try:
                    session.detach()
                except BrowserError:
                    pass
        self.page.bring_to_front()

    def command(self,jid,cmd):
        j = self.store.job(jid)
        if j["name_blocked"] and j["phase"]=="signup" and cmd!="focus":
            return
        fresh = self.open(j)
        self.select_page(j)
        if cmd == "start" and not fresh:
            cmd = "focus"
        if cmd == "link" and j["phase"] == "created":
            if self.sites.kind(self.page.url) != "inbox" or account(self.page) != j["outlook"]:
                self.note(j,"Сначала откройте меню профиля в Outlook и сверьте адрес этой заявки.")
                self.page.bring_to_front()
                return
            since = time.time()
            baseline = [fingerprint(m) for m in self.mail.messages(j["reserve"])]
            self.store.update(jid,phase="linking",since=since,baseline=json.dumps(baseline),old_proofs="null",
                              note="Открываем способы подтверждения личности Microsoft.")
            self.navigate(self.sites.security)
        elif cmd == "verify" and j["phase"] in {"signup","created","done"}:
            self.passwords.interrupt(j)
            self.navigate(self.sites.inbox)
        elif cmd == "security" and j["phase"] == "linking":
            self.navigate(self.sites.security)
        elif cmd == "restart_signup" and j["phase"] == "signup":
            if self.sites.kind(self.page.url) == "inbox" and account(self.page):
                self.inspect(j)
                return
            self.passwords.interrupt(j)
            self.store.password_state(jid,j["pwd_ref"],"advanced","prepared")
            self.navigate(self.sites.signup)
        elif cmd == "masked" and j["phase"] == "linking":
            self.inspect(j,confirm_mask=True)
            return
        elif j["phase"] == "signup" and (cmd=="rename" or (not fresh and not j["opened"])):
            self.last_step = None
            self.navigate(self.sites.signup)
            self.store.update(jid,opened=1)
        elif cmd == "check":
            self.next_mail = 0
        if self.page.url in ("about:blank","chrome-error://chromewebdata/"):
            target = self.sites.security if j["phase"] == "linking" else self.sites.inbox
            self.navigate(self.sites.signup if j["phase"] == "signup" and not j["opened"] else target)
        if cmd=="focus":
            self.focus()
        else:
            self.page.bring_to_front()
        self.inspect(self.store.job(jid))

    def inspect(self,j,confirm_mask=False):
        # URL and closure state are cached by Playwright's sync facade. Pump its
        # dispatcher even on a paused/login screen so a human navigation is observed.
        if self.page and not self.page.is_closed():
            try:
                self.page.wait_for_timeout(0)
            except BrowserError:
                if not self.page.is_closed():
                    raise
        self.select_page(j)
        if not self.page or self.page.is_closed():
            if self.context and self.context.pages:
                self.page = self.context.pages[-1]
            else:
                self.note(j,"Окно закрыто. Нажмите «Продолжить в Microsoft», чтобы восстановить сессию.")
                self.retire()
                return
        page = self.page
        kind = self.sites.kind(page.url)
        if (j["name_blocked"] or not j["opened"]) and j["phase"]=="signup":
            return
        pause=personal_prompt(page,kind)
        if pause and not (pause==OTP and kind=="security" and j["phase"]=="linking"):
            self.last_step=None
            if kind=="signup" and not visible(page,PASSWORD):
                self.passwords.advanced(page,j)
            self.note(j,pause)
            return
        if kind == "signin":
            self.passwords.interrupt(j)
            self.last_step = None
            self.note(j, SIGN_IN)
            return
        if kind == "inbox":
            email = account(page)
            if email and email != j["outlook"]:
                self.note(j,WRONG)
            elif not email:
                self.note(j,"Откройте меню профиля в Outlook, чтобы сверить вошедший аккаунт.")
            elif j["phase"] == "signup":
                self.passwords.advanced(page,j)
                self.store.confirm_account(j,email,CREATED)
            elif j["phase"] == "created":
                # Preserve an actionable Firstmail error until the next separate link attempt.
                if "Firstmail" not in j["note"]:
                    self.note(j,CREATED)
            return
        if not kind:
            if self.unknown(j):
                self.passwords.interrupt(j)
            return
        if visible(page, PASSWORD):
            self.last_step = None
            if kind=="signup" and not visible(page,CODE):
                identity = account(page)
                if identity and identity!=j["outlook"]:
                    self.note(j,WRONG)
                    return
                message = self.passwords.fill(page,j)
                if message:
                    self.note(j,message)
                    return
            self.note(j,"Microsoft просит личное подтверждение. Продолжите в этом окне.")
            return
        if kind == "security" and j["phase"] == "linking":
            self.security(j,confirm_mask)
        elif kind == "signup" and j["phase"] == "signup":
            self.signup(j)
        else:
            self.unknown(j)

    def signup(self,j):
        page = self.page
        username = visible(page,"#MemberName,input[name=MemberName],input[name=NewEmail],#usernameInput,input[name=email]")
        local = j["outlook"].partition("@")[0]
        attempted = (username.input_value().strip().lower() in (local,j["outlook"]) if username
                     else self.last_step==(j["id"],j["outlook"],"username"))
        if attempted and page.get_by_text(re.compile("already (?:has|taken)|is taken|уже (?:занят|используется)|имя занято",re.I)).filter(visible=True).count():
            self.store.reject_name(j,TAKEN)
            return
        if attempted and (visible(page,"#MemberNameError,#usernameError,input[name=email][aria-invalid=true],input[name=MemberName][aria-invalid=true]") or page.get_by_text(
            re.compile(r"(?:username|email address).*(?:is invalid|is not allowed|cannot be used)|(?:имя пользователя|адрес электронной почты).*(?:недопустим|не поддерживается|нельзя использовать)",re.I)).filter(visible=True).count()):
            self.store.reject_name(j,"Microsoft не принимает это имя. Выберите другое имя или резервный адрес.")
            return
        passwordless = page.get_by_text(re.compile(
            r"(?:account (?:was |has been )?created without a password|уч[её]тная запись создана без пароля)",re.I)).filter(visible=True)
        if passwordless.count() and j["pwd_state"]!="no_password_seen":
            self.store.password_state(j["id"],j["pwd_ref"],j["pwd_state"],"no_password_seen")
        # The local part is filled only in the new-address form with explicit domain evidence.
        domain = visible(page,"#domainDropdownId,#LiveDomainBoxList,select[name=LiveDomainBoxList],select[name=domain]")
        suffix = page.get_by_text(re.compile(r"^@?outlook\.com$",re.I)).filter(visible=True)
        if username and (domain or suffix.count()):
            if attempted and username.evaluate("""e=>e.value.length>0 && e.form && !e.form.noValidate &&
                    (e.validity.patternMismatch || e.validity.tooLong || e.validity.badInput)"""):
                self.store.reject_name(j,"Форма Microsoft не принимает это имя. Выберите имя или другой Firstmail.")
                return
            if domain and domain.evaluate("e=>e.tagName") == "SELECT":
                options = domain.locator("option").evaluate_all("es=>es.map(e=>[e.value,e.textContent.trim()])")
                item = next((v for v,t in options if t.lower().lstrip('@') == "outlook.com"),None)
                if item is None:
                    self.note(j,"Выберите домен @outlook.com в окне Microsoft.")
                    return
                domain.select_option(value=item)
            elif domain and domain.inner_text().strip().lower().lstrip("@") != "outlook.com":
                self.note(j,"Выберите домен @outlook.com в окне Microsoft.")
                return
            elif not domain and not suffix.count():
                self.note(j,"Выберите домен @outlook.com в окне Microsoft.")
                return
            self.ordinary(j,"username",[(username,j["outlook"].split("@")[0])])
            return
        new = page.get_by_text(re.compile(r"^(get a new email address|получить новый адрес (электронной )?почты)$",re.I)).filter(visible=True)
        if new.count() == 1 and self.last_step != "new":
            self.last_step = "new"
            new.click()
            return
        profile = self.store.profile()
        fields = []
        present = []
        for field,selector in (("first","#FirstName,input[name=FirstName i],input[autocomplete=given-name]"),
                               ("last","#LastName,input[name=LastName i],input[autocomplete=family-name]")):
            control = visible(page,selector)
            if control:
                self.passwords.advanced(page,j)
                if not profile.get(field):
                    self.ask_field(j,field)
                    return
                fields.append((control,profile.get(field,"")))
                present.append(field)
        if fields:
            self.ordinary(j,"name-"+"-".join(present),fields)
            return
        controls = [visible(page,s) for s in ("#BirthDay,select[name=BirthDay i]","#BirthMonth,select[name=BirthMonth i]",
                                              "#BirthYear,input[name=BirthYear i]","#Country,select[name=Country i]")]
        if any(controls):
            self.passwords.advanced(page,j)
            if any(controls[:3]) and not profile.get("birth"):
                self.ask_field(j,"birth")
                return
            if controls[3] and not profile.get("country"):
                self.ask_field(j,"country")
                return
            dob = date.fromisoformat(profile["birth"]) if profile.get("birth") else None
            vals = [str(dob.day),str(dob.month),str(dob.year)] if dob else ["","",""]
            vals.append(profile.get("country",""))
            self.ordinary(j,"birth-"+"".join(str(i) for i,el in enumerate(controls) if el),
                          [(el,v) for el,v in zip(controls,vals) if el])
            return
        if j["pwd_state"]=="submitted" and any(page.locator(ERROR).filter(visible=True).all_inner_texts()):
            self.note(j,PASSWORD_ERROR)
        else:
            self.unknown(j)

    def ask_field(self,j,key):
        if j["needed_field"]!=key:
            self.store.update(j["id"],needed_field=key,note=f"Для этой формы укажите поле «{PROFILE_FIELDS[key]}».")

    def ordinary(self,j,step,fields):
        marker = (j["id"],j["outlook"],step)
        if self.last_step == marker:
            if time.monotonic()-self.ordinary_started<12:
                self.note(j,"Данные переданы. Ожидаем следующий экран Microsoft.")
            else:
                self.note(j,"Экран Microsoft пока не сменился. Откройте окно и проверьте состояние формы.")
            return
        complete = True
        for control,value in fields:
            if not value:
                complete = False
                continue
            tag = control.evaluate("e=>e.tagName")
            if tag == "SELECT":
                opts = control.locator("option").evaluate_all("es=>es.map(e=>[e.value,e.textContent.trim()])")
                key = next((k for k,t in opts if k.casefold()==value.casefold() or t.casefold()==value.casefold()),None)
                if key is not None:
                    control.select_option(value=key)
                else:
                    complete = False
            elif tag == "INPUT":
                current = control.input_value()
                if not current or (step=="username" and current!=value):
                    control.fill(value)
                elif current != value:
                    complete = False
            else:
                complete = False
        next_btn = self.page.get_by_role("button",name=re.compile(r"^(далее|next|продолжить|continue)$",re.I)).filter(visible=True)
        # A known profile form can advance only when no personal confirmation is visible.
        personal_action = visible(self.page,"input[type=checkbox],input[type=radio],input[type=tel],input[autocomplete=one-time-code]")
        if complete and not personal_action and next_btn.count() == 1 and next_btn.is_enabled():
            self.last_step=marker
            self.ordinary_started=time.monotonic()
            next_btn.click(timeout=1200,no_wait_after=True)
        else:
            self.note(j,"Проверьте данные в Microsoft и продолжите этот шаг вручную.")

    def security(self,j,confirm_mask):
        page = self.page
        email = account(page)
        if email and email != j["outlook"]:
            self.note(j,WRONG)
            return
        if visible(page,CODE):
            if j["submitted_to"] != j["reserve"]:
                self.note(j,"Microsoft просит подтвердить личность. Пройдите проверку в том же окне.")
                return
            if not j["code_screen"]:
                self.store.update(j["id"],code_screen=1)
            self.check_mail(j)
            return
        if email != j["outlook"]:
            self.note(j,"Откройте меню текущего аккаунта Microsoft для проверки адреса. При необходимости войдите снова.")
            return
        proof_path = urlsplit(page.url).path.lower().rstrip("/")
        manage = proof_path.startswith("/proofs/manage") or proof_path.startswith("/security")
        proofs = proof_addresses(page) if manage else None
        if proofs is not None:
            if j["reserve"] in proofs:
                self.store.update(j["id"],phase="done",note="Резервная почта присутствует в способах подтверждения Microsoft.")
                return
            if j["submitted_to"] == j["reserve"] and j["code_screen"] and j["mail_seen"] and j["old_proofs"] != "null":
                new = proofs - set(json.loads(j["old_proofs"]))
                matched = [x for x in new if mask_matches(x,j["reserve"])]
                if len(matched) == 1:
                    if confirm_mask:
                        self.store.update(j["id"],phase="done",note="Вы сверили новый способ в списке Microsoft.")
                    else:
                        self.note(j,MASKED)
                    return
            if not j["submitted_to"]:
                old = json.dumps(sorted(proofs))
                if old != j["old_proofs"]:
                    self.store.update(j["id"],old_proofs=old)
                add = page.get_by_text(re.compile(
                    r"^(add a new way to sign in or verify|добавить новый способ (входа или )?подтверждения( личности)?)$",
                    re.I)).filter(visible=True)
                if add.count() == 1 and self.last_step != "add-proof":
                    self.last_step = "add-proof"
                    add.click()
                    return
        add_page = proof_path.startswith("/proofs/add")
        add_dialog = page.get_by_role("dialog").filter(has=page.get_by_role(
            "heading",name=re.compile("add.*email|добав.*почт",re.I))).filter(visible=True)
        field = None
        selector = "#EmailAddress,#iProofEmail,input[name=EmailAddress],input[name=ProofEmail],input[name=proofEmail],input[type=email]"
        if add_page:
            field = visible(page,selector)
        elif manage and add_dialog.count() == 1:
            field = visible(add_dialog,selector)
        if field:
            existing = field.input_value()
            if existing and existing.lower() != j["reserve"]:
                if j["submitted_to"]:
                    self.store.update(j["id"],submitted_to="",code_screen=0)
                self.note(j,"В форме указан другой адрес. Сверьте способ и очистите поле для новой резервной почты.")
                return
            if not existing:
                field.fill(j["reserve"])
            if j["submitted_to"] != j["reserve"]:
                self.store.update(j["id"],submitted_to=j["reserve"])
            self.note(j,"Проверьте подставленный Firstmail и запросите код в Microsoft.")
        else:
            self.note(j,"В Microsoft выберите добавление нового способа подтверждения и вариант «Электронная почта». При необходимости разверните список способов.")

    def check_mail(self,j):
        if j["mail_seen"]:
            self.note(j,DELIVERED)
            return
        if time.monotonic() < self.next_mail:
            return
        self.next_mail = time.monotonic() + self.interval
        if arrived(self.mail.messages(j["reserve"]),set(json.loads(j["baseline"])),j["since"]):
            self.store.update(j["id"],mail_seen=1,note=DELIVERED)
        else:
            self.note(j,WAIT)

