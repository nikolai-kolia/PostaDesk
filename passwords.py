"""Attended new-password forms. Only submission evidence crosses the browser binding."""
import re
import secrets
import time

from playwright.sync_api import Error as BrowserError


PASSWORD_WAIT = "Переход после пароля начат. Ожидаем следующий экран Microsoft."
PASSWORD_DELAY = "Ответ Microsoft задерживается. Пароль сохранён. Проверьте форму через «Продолжить в Microsoft»."
PASSWORD_BUTTON = "Пароль заполнен. Ожидаем доступную кнопку «Далее» в форме Microsoft."
PASSWORD_ERROR = "Microsoft показал ошибку после пароля. Откройте форму и проверьте сообщение."
CONTINUE = re.compile(r"^(далее|next|продолжить|continue)$",re.I)
REJECTED = re.compile(
    r"password.{0,60}(weak|short|long|must|at least|requirements|common|not allowed|more complex|too many)"
    r"|парол.{0,70}(слаб|корот|длин|требован|должен|слишком прост|распростран|содержать)"
    r"|(?:at least|не менее|минимум)\s+\d+\s+(?:characters|символ)", re.I)
NEXT = r"^(?:далее|next|продолжить|continue|создать учетную запись|создать учётную запись|create account)$"
NEW_HEADING = re.compile(r"(create|choose|set).*(password)|(?:созда|придума|зада).*(парол)",re.I)
NEW_FIELD = "input[autocomplete=new-password],#PasswordInput,input[name=NewPassword i]"
ERROR = "[role=alert],#PasswordError,#PasswordInputError,[data-testid*=error i],[aria-live=assertive]"

# Locators are resolved again in the browser so navigation or a React re-render
# between observation and filling cannot redirect a password into another document.
INSTALL = r"""({url,secret,ref,binding,pattern,heading,errorSelector}) => {
    if (location.href !== url || window !== window.top) return false;
    const fields = [...document.querySelectorAll('input[type=password]')].filter(e => e.getClientRects().length);
    if (!fields.length || fields.length > 2 || fields.some(e => e.disabled || e.readOnly ||
        e.autocomplete === 'current-password')) return false;
    const [first, confirm] = fields;
    if (!(first.autocomplete === 'new-password' || /^(?:PasswordInput|NewPassword)$/i.test(first.id) ||
          /^newpassword$/i.test(first.name) || heading)) return false;
    if (confirm && (confirm.form !== first.form || !(confirm.autocomplete === 'new-password' ||
        /confirm|repeat|reenter|retype|verify|повтор|подтвер/i.test([confirm.id,confirm.name,confirm.placeholder,
            confirm.getAttribute('aria-label'),...[...confirm.labels || []].map(e=>e.textContent)].join(' '))))) return false;
    const form = first.form;
    if (form && form.hasAttribute('action') && new URL(form.action,location.href).origin !== location.origin) return false;
    if (form && form.method.toLowerCase() === 'get' && fields.some(e=>e.name)) return false;
    const old = window.__postaPasswordForm;
    if (old && old.ref === ref && old.first === first && old.confirm === confirm)
        return fields.every(e=>e.value === secret);
    if (old) old.controller.abort();
    const controller = new AbortController();
    const options = {capture:true,signal:controller.signal};
    const next = new RegExp(pattern,'i');
    function signal(matched) {
        if (fields.every(e=>e.isConnected) && location.href === url)
            void window[binding](ref,matched).catch(()=>{});
    }
    const managed = {ref,first,confirm,controller,beforeErrors:[],
        unchanged:()=>fields.every(e=>e.isConnected && e.value===secret)};
    const matches = () => {
        managed.beforeErrors = [...document.querySelectorAll(errorSelector)].filter(e=>e.getClientRects().length)
            .map(e=>[e,e.innerText]);
        return fields.every(e=>e.value === secret && e.validity.valid);
    };
    document.addEventListener('invalid',event=>{
        if (event.isTrusted && fields.includes(event.target) && fields.every(e=>e.value===secret))
            void window[binding](ref,'invalid').catch(()=>{});
    },options);
    document.addEventListener('submit',event=>{
        if (event.isTrusted && form && event.target === form) signal(matches());
    },options);
    document.addEventListener('click',event=>{
        const button = event.target.closest('button,input[type=submit],[role=button]');
        if (!event.isTrusted || !button || (form && button.form !== form && !form.contains(button))) return;
        if (next.test((button.innerText || button.value || button.getAttribute('aria-label') || '').trim()))
            signal(matches());
    },options);
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
    for (const field of fields) {
        setter.call(field,secret);
        field.dispatchEvent(new Event('input',{bubbles:true}));
        field.dispatchEvent(new Event('change',{bubbles:true}));
    }
    window.__postaPasswordForm = managed;
    document.addEventListener('input',event=>{
        if (fields.includes(event.target) && event.target.value !== secret) signal(false);
    },options);
    return fields.every(e=>e.value === secret);
}"""


class RegistrationPasswords:
    def __init__(self,store,sites):
        self.store = store
        self.sites = sites
        self.binding = "postaSubmit" + secrets.token_hex(12)
        self.submissions = {}
        self.ready_since = {}

    def attach(self,context,jid):
        def submission(source,ref,matched):
            page = source["page"]
            if source["frame"] != page.main_frame or self.sites.kind(page.url) != "signup":
                return
            if not isinstance(ref,str):
                return
            if matched=="invalid":
                for state in ("prepared","submitted"):
                    self.store.password_state(jid,ref,state,"rejected")
                self.submissions.pop(jid,None)
                return
            if not isinstance(matched,bool):
                return
            if matched:
                self.store.password_state(jid,ref,"prepared","submitted")
                self.submissions[jid] = (page,ref)
            else:
                self.store.password_state(jid,ref,"submitted","prepared")
                self.submissions.pop(jid,None)
        context.expose_binding(self.binding,submission)

    def interrupt(self,j):
        self.submissions.pop(j["id"],None)
        if j["pwd_state"]=="submitted":
            self.store.password_state(j["id"],j["pwd_ref"],"submitted","prepared")

    def advanced(self,page,j):
        if self.submissions.get(j["id"]) == (page,j["pwd_ref"]):
            self.store.password_state(j["id"],j["pwd_ref"],"submitted","advanced")
            self.submissions.pop(j["id"],None)

    def continue_once(self,page,j,ref,url):
        key=j["id"],ref
        since=self.ready_since.setdefault(key,time.monotonic())
        fallback=PASSWORD_BUTTON if time.monotonic()-since<12 else (
            "Кнопка продолжения недоступна или требует личного действия. Откройте форму Microsoft.")
        buttons=page.get_by_role("button",name=CONTINUE).filter(visible=True)
        if buttons.count()!=1 or not buttons.is_enabled():
            return fallback
        # Pin the physical button. A locator could resolve to an unrelated Next in a replaced SPA view.
        button=buttons.element_handle()
        if not button:
            return fallback
        try:
            if not button.evaluate("""(b,{ref,url})=>{
                const m=window.__postaPasswordForm;
                if(location.href!==url || !m || m.ref!==ref || !m.unchanged() || !b.isConnected) return false;
                const f=m.first.form;
                if(f && b.form!==f && !f.contains(b)) return false;
                if(!f && b.form) return false;
                if(b.hasAttribute('formaction') && new URL(b.formAction,url).origin!==location.origin) return false;
                if(b.hasAttribute('formmethod') && b.formMethod.toLowerCase()!=='post') return false;
                return ![...document.querySelectorAll('input[type=checkbox],input[type=radio],input[type=tel],input[autocomplete=one-time-code]')]
                    .some(e=>e.getClientRects().length);
            }""",{"ref":ref,"url":url}):
                return fallback
            button.click(trial=True,timeout=600)
            if self.store.claim_password_click(j["id"],ref):
                # Persist the intent first. Only the form's actual submit/click listener supplies acceptance evidence.
                button.click(timeout=1200,no_wait_after=True)
            return PASSWORD_WAIT
        except BrowserError:
            if self.store.click_record(j["id"],ref) is not None:
                return PASSWORD_WAIT
            return fallback
        finally:
            try:
                button.dispose()
            except BrowserError:
                pass  # The click can close this document or its window.

    def fill(self,page,j):
        url = page.url
        if self.sites.kind(url)!="signup" or j["phase"]!="signup" or j["name_blocked"]:
            return None
        fields = page.locator("input[type=password]").filter(visible=True)
        heading = page.get_by_role("heading",name=NEW_HEADING).filter(visible=True).count()>0
        if not fields.count() or not (heading or page.locator(NEW_FIELD).filter(visible=True).count()):
            return None
        if page.locator("input[autocomplete=current-password]").filter(visible=True).count():
            return None
        if j["pwd_state"]=="advanced":
            self.store.password_state(j["id"],j["pwd_ref"],"advanced","prepared")
        errors = " ".join(page.locator(ERROR).filter(visible=True).all_inner_texts()).strip()
        native_error = j["pwd_state"]=="rejected"
        rotate = native_error
        if j["pwd_state"]=="submitted" and REJECTED.search(errors):
            # A previous warning can remain visible during the next network request.
            rotate = page.evaluate("""selector=>{
                const managed=window.__postaPasswordForm;
                if (!managed) return true;
                return [...document.querySelectorAll(selector)].some(e=>e.getClientRects().length && e.innerText &&
                    !managed.beforeErrors.some(([old,text])=>old===e && text===e.innerText));
            }""",ERROR)
        sent_at=self.store.click_record(j["id"],j["pwd_ref"])
        if not rotate and (sent_at is not None or j["pwd_state"]=="submitted"):
            if errors and not REJECTED.search(errors):
                return PASSWORD_ERROR
            # A reload can restore a blank password form after an ambiguous submit.
            # Reconnect the saved candidate for a manual retry, without replaying the click.
            fresh_blank=fields.evaluate_all("""es=>es.length>0 && es.every(e=>!e.value) &&
                es[0]!==window.__postaPasswordForm?.first""")
            if fresh_blank and j["pwd_ref"]:
                page.evaluate(INSTALL,dict(url=url,secret=self.store.vault.get(j["pwd_ref"]),ref=j["pwd_ref"],
                                           binding=self.binding,pattern=NEXT,heading=heading,errorSelector=ERROR))
            return PASSWORD_DELAY if time.time()-(sent_at or j["updated"])>=12 else PASSWORD_WAIT
        if rotate and self.store.password_click_count(j["id"])>=3:
            return "Microsoft повторно отклонил пароль. Уточните требования в открытой форме."
        low,high = fields.first.evaluate("e=>[e.minLength,e.maxLength]")
        symbols = False
        if rotate:
            minimum = re.search(r"(?:at least|minimum(?: of)?|минимум|не менее|не менее чем)\s+(\d+)",errors,re.I)
            maximum = re.search(r"(?:at most|maximum(?: of)?|не более|максимум)\s+(\d+)",errors,re.I)
            if minimum:
                low = max(low,int(minimum[1]))
            if maximum:
                high = min(high,int(maximum[1])) if high>0 else int(maximum[1])
            symbols = bool(re.search(r"symbol|special|спец|специальн|знак пунктуации",errors,re.I))
            if native_error and fields.first.evaluate("e=>e.validity.patternMismatch"):
                symbols = True
        if high>=0 and high<max(low,4 if symbols else 3):
            return "Проверьте ограничения поля пароля в Microsoft."
        length=max(24,low)
        if high>=0:
            length=min(length,high)
        ref,value = self.store.password(j,length,symbols,rotate)
        if rotate:
            self.submissions.pop(j["id"],None)
        filled = page.evaluate(INSTALL,dict(url=url,secret=value,ref=ref,binding=self.binding,
                                           pattern=NEXT,heading=heading,errorSelector=ERROR))
        return self.continue_once(page,j,ref,url) if filled else "Проверьте форму нового пароля в окне Microsoft."
