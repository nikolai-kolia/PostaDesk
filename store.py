import csv
import json
import re
import secrets
import sqlite3
import string
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from vault import Vault

PROFILE_FIELDS = {"first":"Имя","last":"Фамилия","birth":"Дата рождения","country":"Страна или регион"}

LOCAL = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}", re.I)
RESERVE = re.compile(r"[a-z0-9][a-z0-9._+-]{0,63}@jadeplasmamail\.com", re.I)


class Problem(Exception):
    """Only these curated messages may be displayed."""


class Store:
    def __init__(self, root: Path):
        root.mkdir(parents=True, exist_ok=True)
        self.root = root
        self.vault = Vault(root / "vault")
        with self.db() as c:
            c.execute("PRAGMA journal_mode=WAL")
        with self.db(True) as c:
            c.execute("""CREATE TABLE IF NOT EXISTS addresses(
              email TEXT PRIMARY KEY COLLATE NOCASE, secret_ref TEXT NOT NULL UNIQUE)""")
            columns = [r["name"] for r in c.execute("PRAGMA table_info(jobs)")]
            upgrade = bool(columns) and "pwd_state" not in columns
            if upgrade:
                c.execute("ALTER TABLE jobs RENAME TO jobs_previous")
            c.execute("""CREATE TABLE IF NOT EXISTS jobs(
              id TEXT PRIMARY KEY, nonce TEXT UNIQUE NOT NULL, outlook TEXT NOT NULL COLLATE NOCASE,
              reserve TEXT NOT NULL UNIQUE REFERENCES addresses(email), phase TEXT NOT NULL DEFAULT 'signup',
              note TEXT NOT NULL DEFAULT 'Открываем окно Microsoft…', created REAL NOT NULL, updated REAL NOT NULL,
              opened INTEGER DEFAULT 0, baseline TEXT, since REAL, mail_seen INTEGER DEFAULT 0,
              code_screen INTEGER DEFAULT 0, submitted_to TEXT DEFAULT '', old_proofs TEXT DEFAULT 'null',
              name_blocked INTEGER NOT NULL DEFAULT 0, actual_outlook TEXT UNIQUE COLLATE NOCASE,
              pwd_state TEXT NOT NULL DEFAULT 'none', pwd_ref TEXT)""")
            if upgrade:
                names = ",".join(columns)
                c.execute(f"INSERT INTO jobs({names}) SELECT {names} FROM jobs_previous")
                c.execute("UPDATE jobs SET actual_outlook=outlook,pwd_state='unknown' WHERE phase!='signup'")
                c.execute("UPDATE jobs SET name_blocked=1 WHERE phase='signup' AND note LIKE 'Это имя занято.%'")
                c.execute("DROP TABLE jobs_previous")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS active_outlook ON jobs(outlook) WHERE name_blocked=0")
            if "needed_field" not in {r["name"] for r in c.execute("PRAGMA table_info(jobs)")}:
                c.execute("ALTER TABLE jobs ADD COLUMN needed_field TEXT")
            c.execute("""CREATE TABLE IF NOT EXISTS password_clicks(
                         job TEXT NOT NULL REFERENCES jobs(id), ref TEXT NOT NULL, started REAL NOT NULL,
                         PRIMARY KEY(job,ref))""")
        self.profile_ref = "profile.dpapi"
        self.key_ref = "api.dpapi"

    @contextmanager
    def db(self, write=False):
        c = sqlite3.connect(self.root / "postadesk.sqlite3", timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            if write:
                c.execute("BEGIN IMMEDIATE")
            yield c
            c.commit()
        except BaseException:
            c.rollback()
            raise
        finally:
            c.close()

    def profile(self):
        if self.vault.exists(self.profile_ref):
            return json.loads(self.vault.get(self.profile_ref))
        return {}

    def supply_field(self,jid,field,value):
        if field not in PROFILE_FIELDS or not isinstance(value,str) or not 1<=len(value.strip())<=120:
            raise Problem("Заполните запрошенное поле профиля.")
        value=value.strip()
        if field=="birth":
            from datetime import date
            try:
                if date.fromisoformat(value)>date.today():
                    raise ValueError()
            except ValueError:
                raise Problem("Укажите действительную дату рождения.") from None
        with self.db(True) as c:
            result=c.execute("""UPDATE jobs SET needed_field=NULL,updated=? WHERE id=? AND
                                phase='signup' AND needed_field=?""",(time.time(),jid,field))
            if result.rowcount!=1:
                raise Problem("Экран изменился. Обновите карточку заявки.")
            profile=self.profile()
            profile[field]=value
            self.vault.put(self.profile_ref,json.dumps(profile,ensure_ascii=False))

    def click_record(self,jid,ref):
        with self.db() as c:
            row=c.execute("SELECT started FROM password_clicks WHERE job=? AND ref=?",(jid,ref)).fetchone()
            return row[0] if row else None

    def claim_password_click(self,jid,ref):
        # A crash after this commit is ambiguous. Reconcile or hand off instead of replaying the click.
        with self.db(True) as c:
            result=c.execute("""INSERT OR IGNORE INTO password_clicks(job,ref,started)
                        SELECT id,pwd_ref,? FROM jobs WHERE id=? AND pwd_ref=? AND
                        phase='signup' AND pwd_state='prepared' AND name_blocked=0""",(time.time(),jid,ref))
            return result.rowcount==1

    def password_click_count(self,jid):
        with self.db() as c:
            return c.execute("SELECT COUNT(*) FROM password_clicks WHERE job=?",(jid,)).fetchone()[0]

    def known(self):
        with self.db() as c:
            return {r[0] for r in c.execute("SELECT email FROM addresses")}

    def add(self, rows):
        count = 0
        with self.db(True) as c:
            for email, password in rows:
                if c.execute("SELECT 1 FROM addresses WHERE email=?", (email,)).fetchone():
                    continue
                ref = uuid.uuid4().hex + ".dpapi"
                self.vault.put(ref, password)
                c.execute("INSERT INTO addresses VALUES(?,?)", (email, ref))
                count += 1
        return count

    def summary(self):
        jobs = self.jobs()
        return dict(total=len(self.known()), active=sum(j["phase"] != "done" for j in jobs),
                    done=sum(j["phase"] == "done" for j in jobs), jobs=jobs)

    def jobs(self):
        with self.db() as c:
            return [dict(r) for r in c.execute("SELECT * FROM jobs ORDER BY created DESC")]

    def job(self, jid):
        with self.db() as c:
            row = c.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
        if row is None:
            raise Problem("Заявка не найдена.")
        return dict(row)

    @staticmethod
    def outlook(name):
        name = name.strip().lower().removesuffix("@outlook.com")
        if not LOCAL.fullmatch(name) or name.endswith(".") or ".." in name:
            raise Problem("Проверьте имя адреса Outlook. Введите латинское имя без пробелов.")
        return name + "@outlook.com"

    def free_addresses(self):
        with self.db() as c:
            return [r[0] for r in c.execute("""SELECT email FROM addresses WHERE email NOT IN
                    (SELECT reserve FROM jobs) ORDER BY rowid""")]

    def name_issue(self,c,address,jid):
        if c.execute("SELECT 1 FROM jobs WHERE outlook=? AND name_blocked=0 AND id!=?",(address,jid)).fetchone():
            return "Такой Outlook уже закреплён за другой заявкой."
        return ""

    def reserve(self, nonce):
        with self.db(True) as c:
            row = c.execute("SELECT id FROM jobs WHERE nonce=?", (nonce,)).fetchone()
            if row:
                return row[0], False
            pending=c.execute("SELECT id FROM jobs WHERE phase='signup' ORDER BY updated DESC LIMIT 1").fetchone()
            if pending:
                return pending[0], False
            row = c.execute("""SELECT email FROM addresses WHERE email NOT IN
                               (SELECT reserve FROM jobs) ORDER BY rowid LIMIT 1""").fetchone()
            if row is None:
                raise Problem("Свободных адресов Firstmail нет. Импортируйте заказ в настройках.")
            if not self.vault.exists(self.key_ref):
                raise Problem("Сначала сохраните API-ключ в настройках Firstmail.")
            jid = uuid.uuid4().hex
            now = time.time()
            outlook = row[0].partition("@")[0] + "@outlook.com"
            issue = self.name_issue(c,outlook,jid)
            if issue:
                c.execute("""INSERT INTO jobs(id,nonce,outlook,reserve,created,updated,name_blocked,note)
                             VALUES(?,?,?,?,?,?,1,?)""",(jid,nonce,outlook,row[0],now,now,issue))
                return jid, True
            c.execute("INSERT INTO jobs(id,nonce,outlook,reserve,created,updated) VALUES(?,?,?,?,?,?)",
                      (jid, nonce, outlook, row[0], now, now))
        return jid, True

    def change_choice(self, jid, *, name=None, reserve=None):
        with self.db(True) as c:
            j = c.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
            if not j or j["phase"] != "signup" or not j["name_blocked"]:
                raise Problem("Изменить пару можно после отказа в имени, до создания Outlook.")
            if reserve is not None:
                free = c.execute("""SELECT email FROM addresses WHERE email=? AND email NOT IN
                                    (SELECT reserve FROM jobs)""",(reserve,)).fetchone()
                if not free:
                    raise Problem("Выбранный Firstmail уже занят. Обновите список свободных адресов.")
                reserve = free[0]
                address = reserve.partition("@")[0]+"@outlook.com"
            else:
                address = self.outlook(name or "")
                reserve = j["reserve"]
            issue = self.name_issue(c,address,jid)
            if issue:
                raise Problem(issue)
            c.execute("""UPDATE jobs SET outlook=?,reserve=?,name_blocked=0,opened=0,pwd_ref=NULL,
                         pwd_state='none',note=?,updated=? WHERE id=?""",
                      (address,reserve,"Открываем форму с выбранным именем…",time.time(),jid))

    def reject_name(self,j,reason):
        with self.db(True) as c:
            c.execute("""UPDATE jobs SET name_blocked=1,note=?,updated=? WHERE id=? AND outlook=?
                         AND phase='signup' AND name_blocked=0""",(reason,time.time(),j["id"],j["outlook"]))

    def password(self,j,length=24,special=False,rotate=False):
        with self.db(True) as c:
            row = c.execute("""SELECT pwd_ref,pwd_state FROM jobs WHERE id=? AND outlook=?
                               AND phase='signup' AND name_blocked=0""",(j["id"],j["outlook"])).fetchone()
            if not row:
                raise Problem("Заявка изменилась. Откройте её снова.")
            if row["pwd_ref"] and not (rotate and row["pwd_state"] in {"submitted","rejected"}):
                return row["pwd_ref"],self.vault.get(row["pwd_ref"])
            groups = [string.ascii_uppercase,string.ascii_lowercase,string.digits]
            if special:
                groups.append("!@#$%_-")
            if not len(groups)<=length<=256:
                raise Problem("Проверьте требования к длине пароля в Microsoft.")
            alphabet = "".join(groups)
            while True:
                value = "".join(secrets.choice(alphabet) for _ in range(length))
                if all(any(ch in group for ch in value) for group in groups):
                    break
            ref = uuid.uuid4().hex+".dpapi"
            self.vault.put(ref,value)
            c.execute("UPDATE jobs SET pwd_ref=?,pwd_state='prepared',updated=? WHERE id=?",
                      (ref,time.time(),j["id"]))
            return ref,value

    def password_state(self,jid,ref,previous,state):
        with self.db(True) as c:
            c.execute("""UPDATE jobs SET pwd_state=?,updated=? WHERE id=? AND pwd_ref IS ? AND
                         phase='signup' AND name_blocked=0 AND pwd_state=?""",(state,time.time(),jid,ref,previous))

    def confirm_account(self,j,email,note):
        with self.db(True) as c:
            c.execute("""UPDATE jobs SET actual_outlook=?,phase='created',needed_field=NULL,note=?,updated=?,
                         pwd_state=CASE pwd_state WHEN 'advanced' THEN 'accepted'
                         WHEN 'no_password_seen' THEN 'passwordless' ELSE 'unknown' END
                         WHERE id=? AND outlook=? AND phase='signup' AND name_blocked=0""",
                      (email,note,time.time(),j["id"],email))

    def update(self, jid, **fields):
        allowed = {"note","phase","opened","baseline","since","mail_seen","code_screen","submitted_to","old_proofs","needed_field"}
        if not fields.keys() <= allowed:
            raise ValueError("Недопустимое поле")
        with self.db(True) as c:
            fields["updated"] = time.time()
            sql = ",".join(k + "=?" for k in fields)
            c.execute("UPDATE jobs SET " + sql + " WHERE id=?", (*fields.values(), jid))

    def credentials(self, email):
        with self.db() as c:
            row = c.execute("SELECT secret_ref FROM addresses WHERE email=?", (email,)).fetchone()
        if not row or not self.vault.exists(self.key_ref):
            raise Problem("Сохраните API-ключ и импортируйте адрес Firstmail.")
        return self.vault.get(self.key_ref), self.vault.get(row[0])


TAKEN = "Это имя занято. Укажите другое имя Outlook или выберите свободный Firstmail."


def parse_order(raw, sep, email_col, pass_col, header, known):
    separators = {"semicolon":";", "comma":",", "colon":":", "tab":"\t", "pipe":"|"}
    if email_col == pass_col or not (0 <= email_col < 64 and 0 <= pass_col < 64):
        raise Problem("Выберите разные столбцы для почты и пароля (от 1 до 64).")
    lines = [(n, s) for n, s in enumerate(raw.lstrip("\ufeff").splitlines(), 1) if s.strip()]
    if header:
        lines = lines[1:]
    if not lines:
        raise Problem("Файл пуст или содержит только заголовок.")
    def split(line, delim):
        return next(csv.reader([line], delimiter=delim, strict=True))
    def score(delim):
        total = 0
        for _, line in lines[:30]:
            try:
                fields = split(line, delim)
                total += bool(len(fields) > max(email_col, pass_col)
                              and RESERVE.fullmatch(fields[email_col].strip()) and fields[pass_col])
            except csv.Error:
                pass
        return total
    if sep == "auto":
        sep = max(separators, key=lambda k: score(separators[k]))
    if sep not in separators:
        raise Problem("Неизвестный разделитель.")
    seen = set(known)
    rows, preview, invalid, duplicates = [], [], [], 0
    for n, line in lines:
        try:
            fields = split(line, separators[sep])
            email, password = fields[email_col].strip().lower(), fields[pass_col]
            if not RESERVE.fullmatch(email) or not password.strip() or len(password) > 4096:
                raise ValueError()
        except (csv.Error, IndexError, ValueError):
            invalid.append(n)
            continue
        duplicate = email in seen
        duplicates += duplicate
        preview.append({"line":n,"email":email,"duplicate":duplicate})
        if not duplicate:
            rows.append((email, password))
            seen.add(email)
    return rows, dict(rows=preview, invalid=invalid, duplicates=duplicates, count=len(rows), sep=sep)


def format_date(value):
    return datetime.fromtimestamp(value).strftime("%d.%m.%Y · %H:%M")

