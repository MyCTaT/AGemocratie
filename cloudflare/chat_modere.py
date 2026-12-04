import re
import secrets
import time
from typing import Annotated

from fastapi import HTTPException, Request, Path
from security_controls import consume_attempts

Identifiant = Annotated[int,Path(ge=1,le=9_007_199_254_740_991)]


def installer(app,core):
    db=core['_bdd']
    rendu=core['_rendu']
    lien=core['_lien']
    lignes=core['_lignes']
    objet=core['_objet']

    def page_number(request,name):
        try:
            return max(1,min(100000,int(request.query_params.get(name,'1'))))
        except ValueError:
            return 1

    def cookie(sujet):
        return f'__Host-chat-{sujet}'

    def empreinte(request,sujet,token):
        return core['_signature'](core['_secret'](request),f'chat-session:{sujet}:{token}'.encode())

    async def moderateur(request):
        return await core['_auth_moderation']['autoriser'](request)

    def csrf(request,compte,form):
        if compte and compte['role']=='moderateur':
            core['_auth_moderation']['csrf'](request,form)
        else:
            core['_csrf_valide'](request,core['_secret'](request),form)

    async def acces(request,ag_id,sujet_id):
        ag=await core['_ag_detail'](request,ag_id)
        sujet=await core['_detail_scrutin'](request,sujet_id)
        if sujet['ag_id']!=ag_id:
            raise HTTPException(404,detail='Sujet introuvable')
        compte=await core['_auth_moderation']['compte'](request) or await core['_compte'](request)
        participant=await core['_acces_ag'](request,ag_id)
        autorise=participant or bool(compte and compte['role'] in ('admin','principal','moderateur'))
        return ag,sujet,compte,participant,autorise

    async def afficher(request,ag_id,sujet_id,*,error=None,status=200,value=''):
        ag,sujet,compte,participant,autorise=await acces(request,ag_id,sujet_id)
        if not autorise:
            return lien(f'/ag/{ag_id}')
        p=page_number(request,'page')
        rows=lignes(await db(request).prepare("SELECT id,numero,texte,publie_le FROM chat_messages WHERE scrutin_id=? AND etat='valide' ORDER BY publie_le DESC,id DESC LIMIT 51 OFFSET ?").bind(sujet_id,(p-1)*50).all())
        personnels=[]
        token=request.cookies.get(cookie(sujet_id),'')
        if re.fullmatch('[A-Za-z0-9_-]{43}',token):
            personnels=lignes(await db(request).prepare('SELECT m.texte,m.etat FROM chat_messages m JOIN chat_pseudos p ON p.scrutin_id=m.scrutin_id AND p.numero=m.numero WHERE m.scrutin_id=? AND p.session_hash=? ORDER BY m.cree_le DESC,m.id DESC LIMIT 10').bind(sujet_id,empreinte(request,sujet_id,token)).all())
        return rendu(request,'chat.html',compte=compte,ag=ag,poll=sujet,messages=list(reversed(rows[:50])),next_page=len(rows)>50,page=p,personnels=personnels,can_send=participant,error=error,statut=status,message_value=value,sent=request.query_params.get('sent')=='1')

    @app.get('/ag/{ag_id}/discussion/{sujet_id}')
    async def discussion(request:Request,ag_id:Identifiant,sujet_id:Identifiant):
        return await afficher(request,ag_id,sujet_id)

    @app.post('/ag/{ag_id}/discussion/{sujet_id}')
    async def envoyer(request:Request,ag_id:Identifiant,sujet_id:Identifiant):
        ag,sujet,compte,participant,autorise=await acces(request,ag_id,sujet_id)
        if not participant:
            return lien(f'/ag/{ag_id}')
        form=await request.form()
        secret=core['_secret'](request)
        csrf(request,compte,form)
        texte=str(form.get('message','')).strip()
        if not 1<=len(texte)<=1000 or '\x00' in texte:
            return await afficher(request,ag_id,sujet_id,error='Le message doit contenir de 1 à 1 000 caractères.',status=400,value=texte[:1000])
        token=request.cookies.get(cookie(sujet_id),'')
        if not re.fullmatch('[A-Za-z0-9_-]{43}',token):
            token=secrets.token_urlsafe(32)
        session_hash=empreinte(request,sujet_id,token)
        window=int(time.time())//900
        scopes=[(core['_signature'](secret,f'chat-access-rate:{window}:{ag_id}:{participant}'.encode()),10),
                (core['_signature'](secret,f'chat-ip:{window}:{core["_ip_normalisee"](request)}'.encode()),300)]
        if not await consume_attempts(db(request),scopes):
            return await afficher(request,ag_id,sujet_id,error='Trop de messages. Réessayez dans 15 minutes.',status=429,value=texte)
        for _ in range(5):
            await db(request).prepare('INSERT OR IGNORE INTO chat_pseudos(scrutin_id,session_hash,numero) VALUES (?,?,?)').bind(sujet_id,session_hash,100000+secrets.randbelow(900000)).run()
            pseudo=objet(await db(request).prepare('SELECT numero FROM chat_pseudos WHERE scrutin_id=? AND session_hash=?').bind(sujet_id,session_hash).first())
            if pseudo:
                break
        else:
            raise HTTPException(503,detail='Envoi temporairement indisponible')
        for _ in range(5):
            inserted=await db(request).prepare('INSERT OR IGNORE INTO chat_messages(id,scrutin_id,numero,texte,cree_le) VALUES (?,?,?,?,?)').bind(1+secrets.randbelow(2**52-1),sujet_id,pseudo['numero'],texte,int(time.time())).run()
            if inserted.meta.changes:
                break
        else:
            raise HTTPException(503,detail='Envoi temporairement indisponible')
        response=lien(f'/ag/{ag_id}/discussion/{sujet_id}?sent=1')
        response.set_cookie(cookie(sujet_id),token,max_age=core['DUREE_ACCES_AG'],secure=True,httponly=True,samesite='lax',path='/')
        return response

    async def tableau(request,*,error=None,status=200):
        compte,refus=await moderateur(request)
        if refus is not None:
            return refus
        etat=request.query_params.get('etat','attente')
        if etat not in ('attente','valide','refuse','retire'):
            etat='attente'
        p=page_number(request,'page')
        j=page_number(request,'journal_page')
        rows=lignes(await db(request).prepare('SELECT m.*,s.assemblee_id AS ag_id,s.titre AS sujet,a.titre AS ag FROM chat_messages m JOIN scrutins s ON s.id=m.scrutin_id JOIN assemblees a ON a.id=s.assemblee_id WHERE m.etat=? ORDER BY m.cree_le,m.id LIMIT 51 OFFSET ?').bind(etat,(p-1)*50).all())
        decisions=lignes(await db(request).prepare('SELECT d.*,m.numero,m.texte,s.titre AS sujet FROM chat_decisions d JOIN chat_messages m ON m.id=d.message_id JOIN scrutins s ON s.id=m.scrutin_id ORDER BY d.le DESC,d.id DESC LIMIT 51 OFFSET ?').bind((j-1)*50).all())
        return rendu(request,'moderation.html',compte=compte,messages=rows[:50],decisions=decisions[:50],page=p,journal_page=j,next_page=len(rows)>50,next_journal=len(decisions)>50,etat=etat,error=error,statut=status,saved=request.query_params.get('saved')=='1')

    @app.get('/moderation')
    async def moderation(request:Request):
        return await tableau(request)

    @app.post('/moderation/messages/{message_id}/decision')
    async def decider(request:Request,message_id:Identifiant):
        compte,refus=await moderateur(request)
        if refus is not None:
            return refus
        form=await request.form()
        csrf(request,compte,form)
        action=str(form.get('action',''))
        motif=str(form.get('motif','')).strip()
        try:
            version=int(form.get('version',''))
        except (ValueError,TypeError):
            version=-1
        if action not in ('valide','refuse','retire') or len(motif)>500 or (action!='valide' and not motif):
            return await tableau(request,error='Choisissez une décision. Un motif est obligatoire pour un refus ou un retrait (500 caractères maximum).',status=400)
        message=objet(await db(request).prepare('SELECT etat,version FROM chat_messages WHERE id=?').bind(message_id).first())
        if message is None:
            raise HTTPException(404,detail='Message introuvable')
        autorise=(message['etat']=='attente' and action in ('valide','refuse')) or (message['etat']=='valide' and action=='retire')
        if not autorise or version!=message['version']:
            return await tableau(request,error='Ce message a déjà été traité. Actualisez la page avant une nouvelle décision.',status=409)
        maintenant=int(time.time())
        result=await db(request).batch([
            db(request).prepare('UPDATE chat_messages SET etat=?,version=version+1,publie_le=? WHERE id=? AND etat=? AND version=?').bind(action,maintenant if action=='valide' else None,message_id,message['etat'],version),
            db(request).prepare('INSERT INTO chat_decisions(message_id,moderateur_id,principal_id,acteur_type,moderateur_nom,ancien_etat,nouvel_etat,motif,le) SELECT ?,?,?,?,?,?,?,?,? WHERE changes()=1').bind(message_id,int(compte['id']) if compte['role']=='moderateur' else None,int(compte['id']) if compte['role']=='principal' else None,compte['role'],compte['identifiant'],message['etat'],action,motif,maintenant),
        ])
        if not result[0].meta.changes:
            return await tableau(request,error='Une autre décision vient d’être enregistrée. Actualisez la page.',status=409)
        return lien('/moderation?saved=1')
