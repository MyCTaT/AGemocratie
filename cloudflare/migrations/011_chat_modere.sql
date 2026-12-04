CREATE TABLE IF NOT EXISTS moderateurs (
    id INTEGER PRIMARY KEY,
    identifiant TEXT NOT NULL,
    mot_de_passe_hash TEXT NOT NULL,
    auth_version INTEGER NOT NULL DEFAULT 1,
    cree_le TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_moderateur_identifiant ON moderateurs(lower(identifiant));
CREATE TABLE IF NOT EXISTS chat_pseudos (
    scrutin_id INTEGER NOT NULL REFERENCES scrutins(id) ON DELETE CASCADE,
    session_hash TEXT NOT NULL,
    numero INTEGER NOT NULL CHECK(numero BETWEEN 100000 AND 999999),
    PRIMARY KEY(scrutin_id,session_hash),
    UNIQUE(scrutin_id,numero)
);
CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY,
    scrutin_id INTEGER NOT NULL REFERENCES scrutins(id) ON DELETE CASCADE,
    numero INTEGER NOT NULL,
    texte TEXT NOT NULL CHECK(length(texte) BETWEEN 1 AND 1000),
    etat TEXT NOT NULL DEFAULT 'attente' CHECK(etat IN ('attente','valide','refuse','retire')),
    cree_le INTEGER NOT NULL,
    publie_le INTEGER,
    version INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY(scrutin_id,numero) REFERENCES chat_pseudos(scrutin_id,numero) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chat_sujet_etat ON chat_messages(scrutin_id,etat,publie_le);
CREATE TABLE IF NOT EXISTS chat_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES chat_messages(id) ON DELETE CASCADE,
    moderateur_id INTEGER REFERENCES moderateurs(id) ON DELETE SET NULL,
    principal_id INTEGER REFERENCES administrateurs(id) ON DELETE SET NULL,
    acteur_type TEXT NOT NULL DEFAULT 'moderateur' CHECK(acteur_type IN ('moderateur','principal')),
    moderateur_nom TEXT NOT NULL,
    ancien_etat TEXT NOT NULL,
    nouvel_etat TEXT NOT NULL,
    motif TEXT NOT NULL CHECK(length(motif)<=500),
    le INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chat_decisions_date ON chat_decisions(le,id);
CREATE TRIGGER IF NOT EXISTS chat_decisions_sans_modification BEFORE UPDATE OF id,message_id,acteur_type,moderateur_nom,ancien_etat,nouvel_etat,motif,le ON chat_decisions
BEGIN SELECT RAISE(ABORT,'moderation history cannot be edited'); END;
