"""Quick checks for concurrency and provider data, without any network connections."""
import sys
import tempfile
import time
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from browser import Sites, mask_matches
from mail import arrived, fingerprint
from store import Store, Problem, parse_order
from keepass_export import export_pair


class Invariants(unittest.TestCase):
    def test_one_reservation_for_concurrent_retries(self):
        with tempfile.TemporaryDirectory() as root:
            db=Store(Path(root))
            db.vault.put(db.key_ref,"sample-key")
            db.add([("first@jadeplasmamail.com","sample-secret"),("second@jadeplasmamail.com","other")])
            with ThreadPoolExecutor(8) as pool:
                results=list(pool.map(lambda _:db.reserve("same-token"),range(12)))
            self.assertEqual(len({jid for jid,_ in results}),1)
            self.assertEqual(sum(fresh for _,fresh in results),1)
            jid=results[0][0]
            self.assertEqual(db.reserve("fresh-home-page"),(jid,False))
            db.confirm_account(db.job(jid),db.job(jid)["outlook"],"Создан")
            self.assertTrue(db.reserve("third-token")[1])
            self.assertEqual(len({j["reserve"] for j in db.jobs()}),2)
            self.assertNotIn(b"sample-secret",(Path(root)/"postadesk.sqlite3").read_bytes())

    def test_import_mapping_and_quoted_password(self):
        raw='password|email\n"x|y"|n@jadeplasmamail.com\nlost\n"xx"|N@jadeplasmamail.com'
        rows,result=parse_order(raw,"auto",1,0,True,set())
        self.assertEqual(rows,[("n@jadeplasmamail.com","x|y")])
        self.assertEqual(result["invalid"],[3])
        self.assertEqual(result["duplicates"],1)

    def test_existing_created_account_does_not_inherit_a_password(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)
            with closing(sqlite3.connect(path/"postadesk.sqlite3")) as c, c:
                c.execute("""CREATE TABLE jobs(id TEXT PRIMARY KEY,nonce TEXT UNIQUE,outlook TEXT UNIQUE,
                          reserve TEXT UNIQUE,phase TEXT,note TEXT,created REAL,updated REAL)""")
                c.execute("INSERT INTO jobs VALUES('old','n','old@outlook.com','old@jadeplasmamail.com','created','',1,1)")
                c.execute("CREATE TABLE addresses(email TEXT PRIMARY KEY,secret_ref TEXT NOT NULL UNIQUE)")
                c.execute("INSERT INTO addresses VALUES('old@jadeplasmamail.com','original.dpapi')")
            db=Store(path)
            j=db.job("old")
            self.assertEqual(j["actual_outlook"],j["outlook"])
            self.assertEqual(j["pwd_state"],"unknown")
            self.assertIsNone(j["pwd_ref"])
            with self.assertRaises(Problem):
                export_pair(db,"old","local-test")

    def test_unsubmitted_candidate_is_never_exportable(self):
        with tempfile.TemporaryDirectory() as root:
            db=Store(Path(root))
            db.vault.put(db.key_ref,"sample-key")
            db.add([("mine@jadeplasmamail.com","sample-secret")])
            jid,_=db.reserve("one")
            ref,secret=db.password(db.job(jid))
            reopened=Store(Path(root))
            self.assertTrue(reopened.password(reopened.job(jid))==(ref,secret))
            db.confirm_account(db.job(jid),"mine@outlook.com","Проверено")
            with self.assertRaises(Problem):
                export_pair(db,jid,"local-test")

    def test_password_click_is_claimed_once_across_restart(self):
        with tempfile.TemporaryDirectory() as root:
            db=Store(Path(root))
            db.vault.put(db.key_ref,"sample-key")
            db.add([("mine@jadeplasmamail.com","sample-secret")])
            jid,_=db.reserve("one")
            ref,secret=db.password(db.job(jid))
            with ThreadPoolExecutor(4) as pool:
                claims=list(pool.map(lambda _:db.claim_password_click(jid,ref),range(8)))
            self.assertEqual(sum(claims),1)
            resumed=Store(Path(root))
            self.assertFalse(resumed.claim_password_click(jid,ref))
            self.assertTrue(resumed.password(resumed.job(jid))==(ref,secret))
            resumed.confirm_account(resumed.job(jid),"mine@outlook.com","Проверено")
            self.assertEqual(resumed.job(jid)["pwd_state"],"unknown")

    def test_mail_freshness(self):
        now=time.time()
        msg=dict(id="1",subject="test",date=now,**{"from":"account-security-noreply@accountprotection.microsoft.com"})
        self.assertFalse(arrived([msg],{fingerprint(msg)},now))
        self.assertFalse(arrived([{**msg,"date":now-3600}],set(),now))
        self.assertFalse(arrived([{**msg,"from":"Microsoft <x@elsewhere.example>"}],set(),now))
        self.assertTrue(arrived([msg],set(),now))

    def test_proof_scope(self):
        self.assertTrue(mask_matches("ab***@jadeplasmamail.com","abcd@jadeplasmamail.com"))
        self.assertFalse(mask_matches("a***@example.org","abcd@jadeplasmamail.com"))
        self.assertFalse(mask_matches("***@jadeplasmamail.com","abcd@jadeplasmamail.com"))
        sites=Sites()
        self.assertEqual(sites.kind("https://account.live.com/proofs/manage/additional"),"security")
        self.assertEqual(sites.kind("https://account.live.com.other.example/proofs/manage"),"")
        self.assertEqual(sites.kind("http://signup.live.com/signup"),"")


if __name__=="__main__":
    unittest.main()

