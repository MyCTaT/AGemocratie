import asyncio
import re
import sqlite3
import unittest
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch
from fastapi.testclient import TestClient
import test_acces_mail as fixture


class ChatTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.MailTests('test_csrf_et_generation_non_verifiee')
        self.f.setUp();self.addCleanup(self.f.doCleanups)
        db=self.f.db.connect()
        db.execute("INSERT INTO moderateurs(id,identifiant,mot_de_passe_hash) VALUES (2,'moderation1','unused'),(3,'moderation2','unused')")
        db.execute("INSERT INTO administrateurs(id,identifiant,mot_de_passe_hash,role) VALUES (4,'admin2','unused','admin')")
        db.close()
        self.mod=self.client_for(2);self.mod2=self.client_for(3)
        self.path='/ag/1/discussion/11'

    def client_for(self,ident=None,moderateur=None):
        c=TestClient(self.f.worker.app,base_url='https://testserver',headers={'origin':'https://testserver'})
        self.addCleanup(c.close)
        if ident:
            use_mod=moderateur if moderateur is not None else ident in (2,3)
            db=self.f.db.connect()
            if use_mod:
                row=dict(db.execute("SELECT *,'moderateur' AS role FROM moderateurs WHERE id=?",(ident,)).fetchone())
                auth=self.f.worker._auth_moderation
                c.cookies.set(auth['SESSION'],self.f.worker._creer_session(bytes.fromhex(self.f.worker._signature(self.f.env.APP_SECRET_KEY.encode(),b'moderation-auth-v1')),row))
            else:
                row=dict(db.execute('SELECT * FROM administrateurs WHERE id=?',(ident,)).fetchone())
                c.cookies.set(self.f.worker.SESSION,self.f.worker._creer_session(self.f.env.APP_SECRET_KEY.encode(),row))
            db.close()
        return c

    def token(self,c,path):
        r=c.get(path);self.assertEqual(r.status_code,200,r.text)
        return re.search(r'name="csrf_token" value="([^"]+)"',r.text)[1]

    def participant(self,c=None):
        c=c or self.f.client
        token=self.f.verified(client=c,email='participant@etu.sorbonne-universite.fr')
        r=c.post('/ag/1/email/generate',data={'csrf_token':token})
        code=re.search(r'<strong>([0-9]{12})</strong>',r.text)[1]
        c.post('/ag/1/access',data={'csrf_token':token,'code':code})
        return c

    def send(self,text='Mon message de discussion',path=None,c=None):
        c=c or self.f.client;path=path or self.path
        t=self.token(c,path)
        r=c.post(path,data={'csrf_token':t,'message':text});self.assertEqual(r.status_code,200,r.text)
        db=self.f.db.connect();row=dict(db.execute('SELECT * FROM chat_messages WHERE texte=? ORDER BY cree_le DESC,id DESC LIMIT 1',(text,)).fetchone());db.close()
        return row

    def decide(self,row,action,c=None,motif=''):
        c=c or self.mod;t=self.token(c,'/moderation')
        return c.post(f'/moderation/messages/{row["id"]}/decision',data={'csrf_token':t,'version':row['version'],'action':action,'motif':motif},follow_redirects=False)

    def test_approval_shared_audit_and_withdrawal(self):
        self.participant();row=self.send('<script>Private pending message</script>')
        viewer=self.client_for(1)
        self.assertNotIn('Private pending message',viewer.get(self.path).text)
        self.assertEqual(self.decide(row,'valide').status_code,303)
        public=viewer.get(self.path).text
        self.assertIn(f'Inconnu {row["numero"]}',public)
        self.assertIn('&lt;script&gt;Private pending message&lt;/script&gt;',public)
        self.assertNotIn('<script>',public)
        journal=self.mod2.get('/moderation').text
        self.assertIn('moderation1',journal);self.assertIn('Private pending message',journal)
        self.assertEqual(self.decide(row,'refuse',c=self.mod2,motif='Concurrent decision').status_code,409)
        row['version']=2
        self.assertEqual(self.decide(row,'retire',c=self.mod2,motif='Hors sujet').status_code,303)
        self.assertNotIn('Private pending message',viewer.get(self.path).text)
        journal=self.mod.get('/moderation').text
        self.assertIn('moderation2',journal);self.assertIn('Hors sujet',journal)
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM chat_decisions').fetchone()[0],2)
        with self.assertRaises(sqlite3.IntegrityError):db.execute("UPDATE chat_decisions SET motif='changed'")
        db.close()

    def test_roles_csrf_reasons_and_private_states(self):
        self.participant();row=self.send('Message qui sera refuse')
        for path in ['/admin','/admin/ags/new','/admin/users','/admin/faq']:
            self.assertEqual(self.mod.get(path,follow_redirects=False).status_code,403,path)
        t=self.token(self.mod,'/moderation')
        self.assertEqual(self.mod.post('/admin/ags/new',data={'csrf_token':t,'title':'Unauthorized'}).status_code,403)
        self.assertEqual(self.f.client.get('/moderation',follow_redirects=False).status_code,303)
        self.assertEqual(self.client_for(4).get('/moderation').status_code,403)
        self.assertEqual(self.mod.post(f'/moderation/messages/{row["id"]}/decision',data={'action':'valide','version':1}).status_code,403)
        self.assertEqual(self.decide(row,'refuse').status_code,400)
        self.assertEqual(self.decide(row,'refuse',motif='Hors sujet').status_code,303)
        self.assertNotIn('Message qui sera refuse',self.client_for(1).get(self.path).text)
        self.assertEqual(self.f.client.post(self.path,data={'message':'missing csrf'}).status_code,403)
        self.assertEqual(self.client_for().get(self.path,follow_redirects=False).status_code,303)

    def test_pseudonyms_scoped_no_vote_links_and_cascading_delete(self):
        self.participant();self.send('Premier message')
        self.send('Deuxieme message')
        self.send('Autre sujet',path='/ag/1/discussion/12')
        db=self.f.db.connect()
        self.assertEqual(db.execute('SELECT count(*) FROM chat_pseudos WHERE scrutin_id=11').fetchone()[0],1)
        self.assertEqual(db.execute('SELECT count(*) FROM chat_pseudos WHERE scrutin_id=12').fetchone()[0],1)
        columns={r[1] for r in db.execute('PRAGMA table_info(chat_pseudos)')}
        self.assertEqual(columns,{'scrutin_id','session_hash','numero'})
        hashes=[r[0] for r in db.execute('SELECT session_hash FROM chat_pseudos')]
        self.assertNotEqual(hashes[0],hashes[1])
        db.execute('DELETE FROM assemblees WHERE id=1')
        for table in ['chat_pseudos','chat_messages','chat_decisions']:
            self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()

    def test_limits_and_subject_separation(self):
        self.participant();t=self.token(self.f.client,self.path)
        self.assertEqual(self.f.client.post(self.path,data={'csrf_token':t,'message':'x'*1001}).status_code,400)
        self.assertEqual(self.f.client.get('/ag/2/discussion/11').status_code,404)
        self.assertEqual(self.mod.post(self.path,data={'csrf_token':self.token(self.mod,self.path),'message':'Moderator without participant access'},follow_redirects=False).status_code,303)
        for i in range(10):self.send(f'Message {i}')
        self.assertEqual(self.f.client.post(self.path,data={'csrf_token':t,'message':'Un message de trop'}).status_code,429)

    def test_principal_can_create_and_delete_moderator(self):
        principal=self.client_for(1);t=self.token(principal,'/admin/users')
        async def fake_hash(value):return 'unused'
        from unittest.mock import patch
        with patch.object(self.f.worker,'_hash_mdp',fake_hash):
            r=principal.post('/admin/moderators/create',data={'csrf_token':t,'username':'moderation3','password':'test-password-long-enough','role':'moderateur'})
            self.assertEqual(r.status_code,200,r.text)
        db=self.f.db.connect();row=dict(db.execute("SELECT *,'moderateur' AS role FROM moderateurs WHERE identifiant='moderation3'").fetchone());db.close()
        self.assertEqual(row['role'],'moderateur')
        self.assertEqual(principal.post(f'/admin/moderators/{row["id"]}/delete',data={'csrf_token':t,'confirmation_identifiant':'moderation3'}).status_code,200)

    def test_deleting_moderator_preserves_the_decision_author(self):
        self.participant();row=self.send()
        self.assertEqual(self.decide(row,'valide').status_code,303)
        principal=self.client_for(1);t=self.token(principal,'/admin/users')
        r=principal.post('/admin/moderators/2/delete',data={'csrf_token':t,'confirmation_identifiant':'moderation1'})
        self.assertEqual(r.status_code,200,r.text)
        db=self.f.db.connect()
        record=db.execute('SELECT moderateur_id,moderateur_nom FROM chat_decisions').fetchone()
        self.assertIsNone(record[0]);self.assertEqual(record[1],'moderation1')
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()
        self.assertIn('moderation1',self.mod2.get('/moderation').text)
        self.assertEqual(self.mod.get('/moderation',follow_redirects=False).status_code,303)

    def test_separate_login_accepts_only_the_matching_role(self):
        c=self.client_for()
        from unittest.mock import patch
        async def correct(password,stored):return password=='test-correct'
        with patch.object(self.f.worker,'_verifie_mdp',correct),patch.object(self.f.worker,'_iterations_mdp',lambda stored:100000):
            t=self.token(c,'/admin/login')
            self.assertEqual(c.post('/admin/login',data={'csrf_token':t,'username':'moderation1','password':'test-correct'}).status_code,401)
            t=self.token(c,'/moderation/login')
            self.assertEqual(c.post('/moderation/login',data={'csrf_token':t,'username':'admin','password':'test-correct'}).status_code,401)
            r=c.post('/moderation/login',data={'csrf_token':t,'username':'moderation1','password':'test-correct'})
            self.assertEqual(r.status_code,200,r.text)
            self.assertTrue(str(r.url).endswith('/moderation'))
            self.assertNotIn('href="/admin"',r.text)
            self.assertNotIn('href="/admin/users"',r.text)
            self.assertIn('/moderation/logout',r.text)

    def test_moderators_have_a_separate_account_management_page(self):
        principal=self.client_for(1)
        r=principal.get('/admin/users');self.assertEqual(r.status_code,200)
        self.assertIn('admin2',r.text);self.assertNotIn('moderation1',r.text)
        self.assertIn('value="admin"',r.text)
        r=principal.get('/admin/moderators');self.assertEqual(r.status_code,200)
        self.assertIn('moderation1',r.text);self.assertNotIn('admin2',r.text)
        self.assertIn('value="moderateur"',r.text)
        self.assertEqual(self.mod.get('/admin/moderators').status_code,403)

    def test_limit_survives_cookie_reset_and_new_ag_session(self):
        self.participant()
        for i in range(10):self.send(f'Message initial {i}')
        self.f.client.cookies.delete('__Host-chat-11')
        db=self.f.db.connect();access=db.execute('SELECT jeton_acces FROM ag_codes WHERE assemblee_id=1').fetchone()[0];db.close()
        self.f.client.cookies.set(self.f.worker._cookie_ag(1),self.f.worker._creer_acces_ag(self.f.env.APP_SECRET_KEY.encode(),1,access))
        t=self.token(self.f.client,self.path)
        self.assertEqual(self.f.client.post(self.path,data={'csrf_token':t,'message':'Contournement interdit'}).status_code,429)
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM chat_messages').fetchone()[0],10);db.close()

    def test_real_concurrent_decisions_produce_one_audit_entry(self):
        self.participant();row=self.send('Message traite simultanement')
        tokens=[self.token(c,'/moderation') for c in [self.mod,self.mod2]]
        barrier=Barrier(2)
        def act(pair):
            c,t=pair;barrier.wait(timeout=10)
            return c.post(f'/moderation/messages/{row["id"]}/decision',data={'csrf_token':t,'version':1,'action':'valide'},follow_redirects=False).status_code
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(act,zip([self.mod,self.mod2],tokens)))
        self.assertEqual(sorted(results),[303,409])
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM chat_decisions').fetchone()[0],1)
        self.assertEqual(db.execute('SELECT version FROM chat_messages').fetchone()[0],2);db.close()

    def test_collisions_retried_and_cookie_hardened(self):
        self.participant();first=self.send('Premier texte')
        t=self.token(self.f.client,self.path)
        with patch('chat_modere.secrets.randbelow',side_effect=[0,first['id']-1,1234567]):
            r=self.f.client.post(self.path,data={'csrf_token':t,'message':'Autre texte'},follow_redirects=False)
        self.assertEqual(r.status_code,303,r.text)
        header=r.headers['set-cookie']
        for marker in ['HttpOnly','Secure','SameSite=lax','Path=/','Max-Age=14400']:
            self.assertIn(marker,header)
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM chat_messages').fetchone()[0],2);db.close()

    def test_pending_refused_and_motifs_are_not_in_other_participants_html(self):
        owner=self.participant();row=self.send('Texte confidentiel en attente')
        viewer=self.client_for()
        for key,value in owner.cookies.items():
            if not key.startswith('__Host-chat-'):viewer.cookies.set(key,value)
        self.assertNotIn('Texte confidentiel en attente',viewer.get(self.path).text)
        self.assertEqual(self.decide(row,'refuse',motif='<script>motif prive</script>').status_code,303)
        text=viewer.get(self.path).text
        self.assertNotIn('Texte confidentiel',text);self.assertNotIn('motif prive',text)
        self.assertIn('Refus',owner.get(self.path).text)
        journal=self.mod2.get('/moderation').text
        self.assertIn('&lt;script&gt;motif prive&lt;/script&gt;',journal)
        self.assertNotIn('<script>',journal)
        self.assertEqual(viewer.get('/moderation?etat=refuse',follow_redirects=False).status_code,303)

    def test_pagination_makes_all_decisions_accessible(self):
        self.participant();row=self.send('Texte de pagination')
        db=self.f.db.connect()
        for i in range(55):
            db.execute("INSERT INTO chat_decisions(id,message_id,moderateur_id,moderateur_nom,ancien_etat,nouvel_etat,motif,le) VALUES (?,?,2,'moderation1','attente','valide',?,?)",(i+1,row['id'],f'motif-{i}',int(time.time())+i))
        db.close()
        first=self.mod.get('/moderation');second=self.mod2.get('/moderation?journal_page=2')
        self.assertEqual(first.status_code,200);self.assertEqual(second.status_code,200)
        self.assertIn('motif-54',first.text);self.assertNotIn('motif-0</p>',first.text)
        self.assertIn('motif-0</p>',second.text);self.assertNotIn('motif-54</p>',second.text)
        self.assertIn('journal_page=2',first.text)

    def test_chat_purge_does_not_change_other_ag_or_votes(self):
        self.participant();row=self.send('Message avant expiration')
        self.assertEqual(self.decide(row,'valide').status_code,303)
        db=self.f.db.connect()
        db.execute("INSERT INTO ag_bulletins(bulletin_id,scrutin_id,choix_id) VALUES ('other-ag',21,210)")
        before_votes=db.execute('SELECT count(*) FROM ag_bulletins').fetchone()[0]
        db.execute("UPDATE scrutins SET debut_utc=strftime('%Y-%m-%dT%H:%M:%SZ','now','-40 days'),fin_utc=strftime('%Y-%m-%dT%H:%M:%SZ','now','-31 days') WHERE assemblee_id=1")
        db.close()
        asyncio.run(self.f.worker.Default().scheduled(None,self.f.env,None))
        db=self.f.db.connect()
        for table in ['chat_messages','chat_pseudos','chat_decisions']:
            self.assertEqual(db.execute('SELECT count(*) FROM '+table).fetchone()[0],0)
        self.assertEqual(db.execute('SELECT count(*) FROM assemblees WHERE id=2').fetchone()[0],1)
        self.assertEqual(db.execute('SELECT count(*) FROM ag_bulletins').fetchone()[0],before_votes)
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()

    def test_cross_origin_and_large_request_rejected_without_inserting(self):
        self.participant();t=self.token(self.f.client,self.path)
        self.assertEqual(self.f.client.post(self.path,data={'csrf_token':t,'message':'Cross origin'},headers={'Origin':'https://example.org'}).status_code,403)
        self.assertEqual(self.f.client.post(self.path,content=b'x'*65537,headers={'content-type':'application/x-www-form-urlencoded'}).status_code,413)
        self.assertEqual(self.f.client.post(self.path,data={'csrf_token':t,'message':'\x00bad'}).status_code,400)
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM chat_messages').fetchone()[0],0);db.close()

    def test_journal_failure_rolls_back_publication(self):
        self.participant();row=self.send('Message non publie sans journal')
        db=self.f.db.connect()
        db.execute("CREATE TRIGGER test_fail_journal BEFORE INSERT ON chat_decisions BEGIN SELECT RAISE(ABORT,'test-only'); END")
        db.close()
        self.assertEqual(self.decide(row,'valide').status_code,500)
        db=self.f.db.connect()
        self.assertEqual(tuple(db.execute('SELECT etat,version FROM chat_messages').fetchone()),('attente',1))
        self.assertEqual(db.execute('SELECT count(*) FROM chat_decisions').fetchone()[0],0);db.close()
        self.assertNotIn('Message non publie sans journal',self.client_for(1).get(self.path).text)

    def test_all_admin_mutations_reject_moderator_role(self):
        token=self.token(self.mod,'/moderation')
        for endpoint in ['/admin/ags/new','/admin/ags/1/delete','/admin/ags/1/codes','/admin/polls/new',
                         '/admin/polls/11/close','/admin/polls/11/delete','/admin/polls/11/description',
                         '/admin/polls/11/schedule','/admin/users/create','/admin/users/1/password',
                         '/admin/users/1/delete','/admin/faq/1/publish']:
            r=self.mod.post(endpoint,data={'csrf_token':token,'role':'principal','title':'Not allowed'},follow_redirects=False)
            self.assertEqual(r.status_code,403,endpoint)
        db=self.f.db.connect()
        self.assertEqual(db.execute('SELECT count(*) FROM assemblees').fetchone()[0],2)
        self.assertEqual(db.execute('SELECT count(*) FROM journal_admin').fetchone()[0],0);db.close()

    def test_migration_is_additive_and_replayable(self):
        db=self.f.db.connect()
        for table in ['chat_decisions','chat_messages','chat_pseudos','moderateurs']:db.execute('DROP TABLE '+table)
        tables=[r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        before={t:sorted(map(tuple,db.execute('SELECT * FROM '+t)),key=repr) for t in tables}
        migration=(fixture.ROOT/'migrations/011_chat_modere.sql').read_text(encoding='utf8')
        db.executescript(migration);db.executescript(migration)
        for table in tables:self.assertEqual(sorted(map(tuple,db.execute('SELECT * FROM '+table)),key=repr),before[table],table)
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()

    def test_existing_production_role_constraint_is_preserved(self):
        db=sqlite3.connect(':memory:')
        db.execute('PRAGMA foreign_keys=ON')
        db.executescript("""
        CREATE TABLE administrateurs(id INTEGER PRIMARY KEY,role TEXT CHECK(role IN ('principal','admin')),mot_de_passe_hash TEXT);
        CREATE TABLE scrutins(id INTEGER PRIMARY KEY);
        INSERT INTO administrateurs VALUES (1,'principal','existing-hash');
        """)
        db.executescript((fixture.ROOT/'migrations/011_chat_modere.sql').read_text(encoding='utf8'))
        db.execute("INSERT INTO moderateurs(id,identifiant,mot_de_passe_hash) VALUES (1,'distinct','moderator-hash')")
        self.assertEqual(db.execute('SELECT * FROM administrateurs').fetchone(),(1,'principal','existing-hash'))
        with self.assertRaises(sqlite3.IntegrityError):db.execute("INSERT INTO administrateurs VALUES (2,'moderateur','bad')")
        self.assertEqual(db.execute('SELECT count(*) FROM moderateurs').fetchone()[0],1)
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()

    def test_copying_moderator_cookie_cannot_authenticate_as_same_id_admin(self):
        db=self.f.db.connect();db.execute("INSERT INTO moderateurs(id,identifiant,mot_de_passe_hash) VALUES (1,'overlap','unused')");db.close()
        mod=self.client_for(1,moderateur=True)
        token=mod.cookies.get(self.f.worker._auth_moderation['SESSION'])
        attacker=self.client_for();attacker.cookies.set(self.f.worker.SESSION,token)
        self.assertEqual(attacker.get('/admin',follow_redirects=False).status_code,303)
        principal=self.client_for(1)
        reverse=self.client_for();reverse.cookies.set(self.f.worker._auth_moderation['SESSION'],principal.cookies.get(self.f.worker.SESSION))
        self.assertEqual(reverse.get('/moderation',follow_redirects=False).status_code,303)

    def test_moderator_logout_does_not_change_same_id_admin(self):
        db=self.f.db.connect();db.execute("INSERT INTO moderateurs(id,identifiant,mot_de_passe_hash) VALUES (1,'overlap','unused')");db.close()
        mod=self.client_for(1,moderateur=True);principal=self.client_for(1)
        t=self.token(mod,'/moderation')
        self.assertEqual(mod.post('/moderation/logout',data={'csrf_token':t},follow_redirects=False).status_code,303)
        self.assertEqual(principal.get('/admin').status_code,200)
        db=self.f.db.connect()
        self.assertEqual(db.execute('SELECT auth_version FROM administrateurs WHERE id=1').fetchone()[0],1)
        self.assertEqual(db.execute('SELECT auth_version FROM moderateurs WHERE id=1').fetchone()[0],2);db.close()

    def test_moderation_csrf_cannot_be_replayed_in_admin_space(self):
        principal=self.client_for(1)
        token=self.token(self.mod,'/moderation')
        principal.cookies.set(self.f.worker.CSRF,token)
        r=principal.post('/admin/ags/new',data={'csrf_token':token,'title':'Forged request'},follow_redirects=False)
        self.assertEqual(r.status_code,403)
        db=self.f.db.connect();self.assertEqual(db.execute('SELECT count(*) FROM assemblees').fetchone()[0],2);db.close()

    def test_principal_decision_has_a_distinct_actor_reference(self):
        self.participant();row=self.send('Message valide par le principal')
        self.assertEqual(self.decide(row,'valide',c=self.client_for(1)).status_code,303)
        db=self.f.db.connect()
        self.assertEqual(tuple(db.execute('SELECT moderateur_id,principal_id,acteur_type FROM chat_decisions').fetchone()),(None,1,'principal'))
        self.assertFalse(db.execute('PRAGMA foreign_key_check').fetchall());db.close()

    def test_password_reset_revokes_only_moderator_sessions(self):
        db=self.f.db.connect();db.execute("INSERT INTO moderateurs(id,identifiant,mot_de_passe_hash) VALUES (1,'overlap','unused')");db.close()
        mod=self.client_for(1,moderateur=True);principal=self.client_for(1)
        t=self.token(principal,'/admin/moderators')
        async def hashed(password):return 'new-test-hash'
        with patch.object(self.f.worker,'_hash_mdp',hashed):
            r=principal.post('/admin/moderators/1/password',data={'csrf_token':t,'password':'a-long-test-password'})
        self.assertEqual(r.status_code,200)
        self.assertEqual(mod.get('/moderation',follow_redirects=False).status_code,303)
        self.assertEqual(principal.get('/admin').status_code,200)
        db=self.f.db.connect()
        self.assertEqual(tuple(db.execute('SELECT auth_version,mot_de_passe_hash FROM administrateurs WHERE id=1').fetchone()),(1,'unused'))
        self.assertEqual(tuple(db.execute('SELECT auth_version,mot_de_passe_hash FROM moderateurs WHERE id=1').fetchone()),(2,'new-test-hash'));db.close()

    def test_revoked_login_session_is_cleared_before_new_csrf_form(self):
        db=self.f.db.connect();db.execute('UPDATE moderateurs SET auth_version=2 WHERE id=2');db.close()
        r=self.mod.get('/moderation/login',follow_redirects=False)
        self.assertEqual(r.status_code,303)
        self.assertTrue(any('__Host-moderation-session=' in x and 'Max-Age=0' in x for x in r.headers.get_list('set-cookie')))
        self.mod.cookies.clear()
        self.assertEqual(self.mod.get('/moderation/login').status_code,200)
