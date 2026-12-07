from io import BytesIO

from pykeepass import create_database

from store import Problem


def export_pair(store, jid, master):
    job = store.job(jid)
    if (job["phase"] not in {"created","linking","done"} or job["pwd_state"] != "accepted"
            or not job["pwd_ref"] or not job["actual_outlook"]):
        raise Problem("Для экспорта нужен подтверждённый ящик с принятым паролем Outlook.")
    if not isinstance(master,str) or not master or len(master)>4096:
        raise Problem("Введите мастер-пароль для файла KeePass (до 4096 символов).")
    address = job["actual_outlook"]
    with BytesIO() as initial, BytesIO() as result:
        db = create_database(initial,password=master)
        entry = db.add_entry(db.root_group,address,address,store.vault.get(job["pwd_ref"]))
        entry.set_custom_property("Резервная почта",job["reserve"])
        db.save(result)
        return address+".kdbx", result.getvalue()
