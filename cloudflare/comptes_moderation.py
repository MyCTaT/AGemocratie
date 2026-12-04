import re

from fastapi import HTTPException, Request, Path
from typing import Annotated
from security_controls import consume_attempts

SESSION='__Host-moderation-session'
CSRF='__Host-moderation-csrf'
Identifiant=Annotated[int,Path(ge=1,le=9_007_199_254_740_991)]


def installer(app,core):
    def secret(request):
        return bytes.fromhex(core['_signature'](core['_secret'](request),b'moderation-auth-v1'))

    class RequeteModeration:
        def __init__(self,request):
            self.original=request
            self.cookies=dict(request.cookies)
            self.cookies[core['SESSION']]=request.cookies.get(SESSION,'')
            self.cookies[core['CSRF']]=request.cookies.get(CSRF,'')

        def __getattr__(self,name):
            return getattr(self.original,name)

    async def compte(request):
        session=core['_lire_session'](RequeteModeration(request),secret(request))
        if session is None:
            return None
        row=core['_objet'](await core['_bdd'](request).prepare(
            "SELECT id,identifiant,auth_version,'moderateur' AS role FROM moderateurs WHERE id=?"
        ).bind(session['i']).first())
        return row if row and row['auth_version']==session['v'] else None

    def csrf(request,form):
        core['_csrf_valide'](RequeteModeration(request),secret(request),form)

    async def autoriser(request):
        mod=await compte(request)
        if mod:
            return mod,None
        admin=await core['_compte'](request)
        if admin and admin['role']=='principal':
            return admin,None
        if admin:
            raise HTTPException(403,detail='Accès réservé à la modération')
        return None,core['_lien']('/moderation/login')

    @app.get('/moderation/login')
    async def connexion_page(request:Request):
        if await compte(request):
            return core['_lien']('/moderation')
        if request.cookies.get(SESSION):
            response=core['_lien']('/moderation/login')
            for name in [SESSION,CSRF]:response.delete_cookie(name,path='/',secure=True,httponly=True,samesite='lax')
            return response
        return core['_rendu'](request,'login.html',moderator_login=True)

    @app.post('/moderation/login')
    async def connexion(request:Request):
        form=await request.form()
        csrf(request,form)
        username=str(form.get('username','')).strip()
        password=str(form.get('password',''))
        if len(username)>64 or len(password)>512:
            raise HTTPException(400,detail='Données incorrectes')
        db=core['_bdd'](request)
        scopes=core['_portees'](request,username,secret(request))
        if not await consume_attempts(db,scopes):
            return core['_rendu'](request,'login.html',moderator_login=True,statut=429,error='Trop de tentatives. Réessayez dans 15 minutes.')
        row=core['_objet'](await db.prepare(
            "SELECT id,identifiant,mot_de_passe_hash,auth_version,'moderateur' AS role FROM moderateurs WHERE lower(identifiant)=lower(?)"
        ).bind(username).first())
        dummy=f"pbkdf2_sha256${core['ITERATIONS_COURANTES']}$"+'00'*16+'$'+'00'*32
        valid=await core['_verifie_mdp'](password or '\x00',row['mot_de_passe_hash'] if row else dummy)
        if not (row and valid):
            return core['_rendu'](request,'login.html',moderator_login=True,statut=401,error='Identifiant ou mot de passe incorrect.')
        response=core['_lien']('/moderation')
        response.set_cookie(SESSION,core['_creer_session'](secret(request),row),max_age=core['DUREE_SESSION'],secure=True,httponly=True,samesite='lax',path='/')
        response.set_cookie(CSRF,core['_jeton_csrf'](secret(request),row),max_age=core['DUREE_SESSION'],secure=True,httponly=True,samesite='lax',path='/')
        return response

    @app.post('/moderation/logout')
    async def deconnexion(request:Request):
        form=await request.form()
        csrf(request,form)
        mod=await compte(request)
        if mod:
            await core['_bdd'](request).prepare('UPDATE moderateurs SET auth_version=auth_version+1 WHERE id=?').bind(mod['id']).run()
        response=core['_lien']('/moderation/login')
        for name in [SESSION,CSRF]:response.delete_cookie(name,path='/',secure=True,httponly=True,samesite='lax')
        return response

    @app.get('/admin/moderators')
    async def comptes(request:Request):
        admin,refus=await core['_auth'](request,principal=True)
        if refus is not None:return refus
        rows=core['_lignes'](await core['_bdd'](request).prepare("SELECT id,identifiant AS username,'moderateur' AS role FROM moderateurs ORDER BY id").all())
        return core['_rendu'](request,'admin_users.html',compte=admin,users=rows,moderator_management=True,
            created=request.query_params.get('created')=='1',changed=request.query_params.get('changed')=='1',removed=request.query_params.get('removed')=='1')

    @app.post('/admin/moderators/create')
    async def creer(request:Request):
        admin,refus=await core['_auth'](request,principal=True)
        if refus is not None:return refus
        form=await request.form();core['_csrf_valide'](request,core['_secret'](request),form)
        username=str(form.get('username','')).strip().lower();password=str(form.get('password',''))
        if form.get('role','moderateur')!='moderateur' or not re.fullmatch('[a-z0-9_-]{3,32}',username) or not core['MOT_DE_PASSE_MIN']<=len(password)<=256:
            raise HTTPException(400,detail='Identifiant, rôle ou mot de passe invalide')
        hashed=await core['_hash_mdp'](password)
        try:
            await core['_bdd'](request).batch([
                core['_bdd'](request).prepare('INSERT INTO moderateurs(identifiant,mot_de_passe_hash) VALUES (?,?)').bind(username,hashed),
                core['_bdd'](request).prepare("INSERT INTO journal_admin(admin_id,action,cible_type,cible_id) VALUES (?,'create_moderator','moderateur',?)").bind(admin['id'],username),
            ])
        except Exception:
            raise HTTPException(409,detail='Identifiant déjà utilisé ou création indisponible') from None
        return core['_lien']('/admin/moderators?created=1')

    @app.post('/admin/moderators/{identifiant}/password')
    async def changer_mdp(request:Request,identifiant:Identifiant):
        admin,refus=await core['_auth'](request,principal=True)
        if refus is not None:return refus
        form=await request.form();core['_csrf_valide'](request,core['_secret'](request),form)
        password=str(form.get('password',''))
        if not core['MOT_DE_PASSE_MIN']<=len(password)<=256:raise HTTPException(400,detail='Mot de passe invalide')
        hashed=await core['_hash_mdp'](password)
        result=await core['_bdd'](request).batch([
            core['_bdd'](request).prepare('UPDATE moderateurs SET mot_de_passe_hash=?,auth_version=auth_version+1 WHERE id=?').bind(hashed,identifiant),
            core['_bdd'](request).prepare("INSERT INTO journal_admin(admin_id,action,cible_type,cible_id) SELECT ?,'change_moderator_password','moderateur',? WHERE changes()=1").bind(admin['id'],str(identifiant)),
        ])
        if not result[0].meta.changes:raise HTTPException(404,detail='Compte introuvable')
        return core['_lien']('/admin/moderators?changed=1')

    @app.post('/admin/moderators/{identifiant}/delete')
    async def supprimer(request:Request,identifiant:Identifiant):
        admin,refus=await core['_auth'](request,principal=True)
        if refus is not None:return refus
        form=await request.form();core['_csrf_valide'](request,core['_secret'](request),form)
        result=await core['_bdd'](request).batch([
            core['_bdd'](request).prepare('DELETE FROM moderateurs WHERE id=? AND identifiant=?').bind(identifiant,str(form.get('confirmation_identifiant',''))),
            core['_bdd'](request).prepare("INSERT INTO journal_admin(admin_id,action,cible_type,cible_id) SELECT ?,'delete_moderator','moderateur',? WHERE changes()=1").bind(admin['id'],str(identifiant)),
        ])
        if not result[0].meta.changes:raise HTTPException(400,detail='Compte ou confirmation incorrecte')
        return core['_lien']('/admin/moderators?removed=1')

    return {'compte':compte,'autoriser':autoriser,'csrf':csrf,'secret':secret,'request':RequeteModeration,'SESSION':SESSION,'CSRF':CSRF}
