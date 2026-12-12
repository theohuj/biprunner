// Serveur de Bip Runner : comptes, classement, parties classées, commandes CAP-Game.
import { getStore } from '@netlify/blobs';
import { randomBytes, scryptSync, timingSafeEqual, createHash } from 'node:crypto';

export const config = { path: '/api/*' };

const ELO0 = 1000, ADMIN = 'cap-game';
const SESSION_MS = 30 * 24 * 3600 * 1000;
const QUEUE_STALE = 7000, JOIN_TIMEOUT = 15000, GONE = 8000, COUNTDOWN = 3500;

class Fail extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (status, msg) => { throw new Fail(status, msg); };
const store = () => getStore({ name: 'bip-runner', consistency: 'strong' });
const sha = (s) => createHash('sha256').update(String(s)).digest('hex');
const hashPw = (pw, salt) => scryptSync(String(pw), String(salt), 32).toString('hex');
// Comparaison à temps constant de deux chaînes hex (hash scrypt ou secret admin).
function sameHex(a, b) {
  const aa = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (aa.length !== bb.length) return false;
  return timingSafeEqual(aa, bb);
}
const int = (v, min, max) => Math.min(max, Math.max(min, Math.floor(Number(v)) || 0));

// Modification sûre : recommence si quelqu'un d'autre a écrit entre-temps.
async function mutate(key, fn) {
  const s = store();
  for (let i = 0; i < 12; i++) {
    const cur = await s.getWithMetadata(key, { type: 'json' });
    const next = fn(cur ? cur.data : null);
    if (next === undefined) return cur ? cur.data : null;
    const r = await s.setJSON(key, next, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (r.modified) return next;
    await new Promise((ok) => setTimeout(ok, 20 + Math.random() * 60 * (i + 1)));
  }
  fail(503, 'Serveur occupé, réessayez.');
}
const read = (key) => store().get(key, { type: 'json' });

const profile = (u) => ({
  pseudo: u.pseudo, elo: u.elo, wins: u.wins, losses: u.losses, draws: u.draws, games: u.games, best: u.best,
  grants: u.grants || { items: [], coins: 0 }
});

async function openSession(user) {
  const token = randomBytes(24).toString('hex');
  await store().setJSON('session/' + sha(token), { key: user.pseudo.toLowerCase(), exp: Date.now() + SESSION_MS });
  return { token, me: profile(user) };
}
async function auth(body) {
  const token = String(body.token || '');
  const s = token && await read('session/' + sha(token));
  if (!s || s.exp < Date.now()) fail(401, 'Session expirée, reconnectez-vous.');
  const u = await read('user/' + s.key);
  if (!u) fail(401, 'Compte introuvable.');
  return { key: s.key, u, token };
}
function credentials(body) {
  const pseudo = String(body.pseudo || '').trim(), password = String(body.password || '');
  if (!/^[A-Za-z0-9_-]{3,16}$/.test(pseudo)) fail(400, 'Pseudo invalide : 3 à 16 lettres, chiffres, - ou _.');
  if (!password) fail(400, 'Entrez votre mot de passe.');
  if (password.length > 64) fail(400, 'Mot de passe trop long (64 caractères max.).');
  return { pseudo, password, key: pseudo.toLowerCase() };
}

let lbCache = null;
async function leaderboard() {
  if (lbCache && Date.now() - lbCache.at < 10000) return lbCache.top;
  const { blobs } = await store().list({ prefix: 'user/' });
  const users = (await Promise.all(blobs.map((b) => read(b.key)))).filter(Boolean);
  const top = users.sort((a, b) => b.elo - a.elo || String(a.pseudo).localeCompare(String(b.pseudo))).slice(0, 10)
    .map((u) => ({ pseudo: u.pseudo, elo: u.elo, wins: u.wins, losses: u.losses }));
  lbCache = { at: Date.now(), top };
  return top;
}

// Applique le résultat d'un match aux deux joueurs (une seule fois grâce au drapeau settled).
async function settleOnce(id, m) {
  // Réserve le règlement : seul le premier appelant continue.
  const reserved = await mutate('match/' + id, (old) => {
    if (!old || !old.decided || old.results || old.settling) return undefined;
    return { ...old, settling: true };
  });
  if (!reserved) {
    // Déjà en cours ou déjà fait : attendre un peu le résultat.
    for (let i = 0; i < 8; i++) {
      const cur = await read('match/' + id);
      if (cur && cur.results) return cur;
      await new Promise((ok) => setTimeout(ok, 40 + i * 30));
    }
    return read('match/' + id);
  }

  const [a, b] = m.keys;
  const ua = await read('user/' + a);
  const ub = await read('user/' + b);
  if (!ua || !ub) {
    return mutate('match/' + id, (old) => old ? { ...old, settling: false } : undefined);
  }
  const before = { [a]: ua.elo, [b]: ub.elo };
  const out = {};
  for (const [me, other] of [[a, b], [b, a]]) {
    const sv = m.winner === null ? 0.5 : m.winner === me ? 1 : 0;
    const exp = 1 / (1 + Math.pow(10, (before[other] - before[me]) / 400));
    const neo = Math.max(100, Math.round(before[me] + 32 * (sv - exp)));
    const delta = neo - before[me];
    await mutate('user/' + me, (u) => ({
      ...u,
      elo: Math.max(100, u.elo + delta),
      games: (u.games || 0) + 1,
      wins: (u.wins || 0) + (sv === 1 ? 1 : 0),
      losses: (u.losses || 0) + (sv === 0 ? 1 : 0),
      draws: (u.draws || 0) + (sv === 0.5 ? 1 : 0)
    }));
    out[me] = { res: sv === 1 ? 'win' : sv === 0 ? 'loss' : 'draw', delta, elo: before[me] + delta };
  }
  lbCache = null;
  return mutate('match/' + id, (old) => {
    if (!old) return undefined;
    if (old.results) return old;
    return { ...old, results: out, settling: false };
  });
}

// Décide du vainqueur à partir de l'état du match.
function decide(m, now) {
  if (m.decided) return;
  const [a, b] = m.keys, A = m.p[a], B = m.p[b];
  const end = (winner, forfeit) => { m.decided = true; m.winner = winner; m.forfeit = !!forfeit; };
  if (A.forfeit) return end(b, true);
  if (B.forfeit) return end(a, true);
  if (A.dead && B.dead) return end(A.final > B.final ? a : B.final > A.final ? b : null);
  for (const [me, X, other, Y] of [[a, A, b, B], [b, B, a, A]]) {
    if (X.dead && !Y.dead) {
      if (Y.score > X.final) return end(other);
      if (now - Y.seen > GONE) return end(me, true);
    }
    if (!X.dead && !Y.dead && now - Y.seen > GONE && now - X.seen <= GONE) return end(me, true);
  }
}

const routes = {
  async register(body) {
    const { pseudo, password, key } = credentials(body);
    if (password.length < 6) fail(400, 'Le mot de passe doit faire au moins 6 caractères.');
    if (key === ADMIN) {
      const secret = process.env.ADMIN_PASSWORD;
      if (!secret || !sameHex(password, secret)) fail(400, 'Ce pseudo est réservé au propriétaire du jeu.');
    }
    const salt = randomBytes(16).toString('hex');
    const user = { pseudo, salt, hash: hashPw(password, salt), created: Date.now(), elo: ELO0, wins: 0, losses: 0, draws: 0, games: 0, best: 0 };
    const r = await store().setJSON('user/' + key, user, { onlyIfNew: true });
    if (!r.modified) fail(409, 'Ce pseudo est déjà pris.');
    lbCache = null;
    return openSession(user);
  },

  async login(body) {
    const { password, key } = credentials(body);
    const u = await read('user/' + key);
    if (!u) fail(400, 'Compte inconnu. Utilisez « Créer le compte ».');
    const lock = await read('lock/' + key);
    if (lock && lock.n >= 8 && Date.now() - lock.at < 60000) fail(429, 'Trop d’essais, attendez une minute.');
    if (!sameHex(hashPw(password, u.salt), u.hash)) {
      await mutate('lock/' + key, (l) => ({ n: l && Date.now() - l.at < 60000 ? (l.n || 0) + 1 : 1, at: Date.now() }));
      fail(400, 'Mot de passe incorrect.');
    }
    // Réussite : on efface le verrouillage anti-bruteforce.
    try { await store().delete('lock/' + key); } catch (_) {}
    return openSession(u);
  },

  async logout(body) {
    if (body.token) await store().delete('session/' + sha(String(body.token)));
    return {};
  },

  async me(body) { return { me: profile((await auth(body)).u) }; },

  async top() { return { top: await leaderboard() }; },

  async best(body) {
    const { key } = await auth(body);
    const score = int(body.score, 0, 1e7);
    await mutate('user/' + key, (u) => (score > (u.best || 0) ? { ...u, best: score } : undefined));
    return {};
  },

  // Salon d'attente : le client appelle cette route toutes les 1,5 s pendant la recherche.
  async queue(body) {
    const { key, u } = await auth(body);
    const now = Date.now();
    let createdMatch = null;
    const lobby = await mutate('lobby', (old) => {
      const l = {};
      for (const [k, v] of Object.entries(old || {})) if (now - v.seen < QUEUE_STALE) l[k] = v;
      if (body.cancel) { delete l[key]; return l; }

      // Déjà apparié : on prolonge juste la présence.
      if (l[key] && l[key].match && !body.fresh) {
        l[key] = { ...l[key], seen: now, elo: u.elo, pseudo: u.pseudo };
        return l;
      }

      l[key] = { seen: now, elo: u.elo, pseudo: u.pseudo };

      // Appariement déterministe : le plus petit pseudo propose, évite les doubles créations.
      const free = Object.keys(l).filter((k) => k !== key && !l[k].match)
        .sort((x, y) => Math.abs(l[x].elo - u.elo) - Math.abs(l[y].elo - u.elo) || x.localeCompare(y));
      const other = free[0];
      if (other) {
        // Un seul des deux crée le match (ordre lexicographique des clés).
        const a = key < other ? key : other;
        const b = key < other ? other : key;
        if (key === a) {
          const id = randomBytes(8).toString('hex');
          l[a].match = { id, opp: l[b].pseudo, oppElo: l[b].elo };
          l[b].match = { id, opp: l[a].pseudo, oppElo: l[a].elo };
          createdMatch = { id, keys: [a, b] };
        }
      }
      return l;
    });

    if (createdMatch) {
      const blank = () => ({ ready: false, score: 0, dead: false, final: 0, seen: now, forfeit: false });
      const { id, keys } = createdMatch;
      await store().setJSON('match/' + id, {
        created: now,
        keys,
        p: { [keys[0]]: blank(), [keys[1]]: blank() }
      });
    }

    const match = lobby[key] ? lobby[key].match || null : null;
    return { match, waiting: Object.values(lobby).filter((v) => !v.match).length };
  },

  // Match en cours : chaque joueur envoie son état et reçoit celui de l'adversaire.
  async match(body) {
    const { key } = await auth(body);
    const id = String(body.id || '');
    if (!/^[a-f0-9]{16}$/.test(id)) fail(400, 'Match invalide.');
    let needSettle = false;
    let m = await mutate('match/' + id, (old) => {
      needSettle = false;
      if (!old) return undefined;
      if (!old.p || !old.p[key]) fail(400, 'Ce match n’est pas le vôtre.');
      if (old.results) return undefined; // déjà réglé : lecture seule côté mutate
      if (old.cancelled) return undefined;
      const now = Date.now(), x = old.p[key];
      x.seen = now;
      x.ready = true;

      if (!old.startAt) {
        if (old.keys.every((k) => old.p[k].ready)) old.startAt = now + COUNTDOWN;
        else if (now - old.created > JOIN_TIMEOUT || body.forfeit) old.cancelled = true;
        return old;
      }

      if (body.forfeit) x.forfeit = true;
      if (now >= old.startAt - 500 && !x.dead) {
        // Le score ne peut qu'augmenter (anti-triche basique).
        x.score = int(body.score, x.score, 1e7);
        if (body.dead) { x.dead = true; x.final = x.score; }
      }
      decide(old, now);
      if (old.decided && !old.results && !old.settling) needSettle = true;
      return old;
    });

    // Match absent / déjà lu en mode résultats.
    if (!m) {
      m = await read('match/' + id);
      if (!m) return { pending: true };
      if (!m.p || !m.p[key]) fail(400, 'Ce match n’est pas le vôtre.');
    }

    if (needSettle || (m.decided && !m.results)) {
      m = await settleOnce(id, m) || m;
    }

    const oppKey = m.keys.find((k) => k !== key);
    const o = m.p[oppKey] || { score: 0, dead: false, final: 0 };
    const result = m.results ? { ...m.results[key], forfeit: !!m.forfeit } : null;
    return {
      cancelled: !!m.cancelled,
      startIn: m.startAt ? m.startAt - Date.now() : null,
      opp: { score: o.score, dead: !!o.dead, final: o.final || 0 },
      result,
      me: result ? profile(await read('user/' + key)) : undefined
    };
  },

  async admin(body) {
    const { key } = await auth(body);
    if (key !== ADMIN) fail(400, 'Réservé au compte CAP-Game.');
    const target = String(body.target || '').toLowerCase();
    if (!/^[a-z0-9_-]{3,16}$/.test(target)) fail(400, 'Pseudo invalide.');
    const u = await mutate('user/' + target, (old) => {
      if (!old) fail(400, 'Aucun joueur avec ce pseudo.');
      if (body.grants) {
        const items = (Array.isArray(body.grants.items) ? body.grants.items : [])
          .filter((x) => typeof x === 'string' && x.length < 60).slice(0, 300);
        return { ...old, grants: { items, coins: int(body.grants.coins, -1e9, 1e9) } };
      }
      if (body.elo !== undefined) return { ...old, elo: int(body.elo, 100, 4000) };
      return undefined;
    });
    lbCache = null;
    return { player: profile(u) };
  }
};

export default async (req) => {
  const reply = (status, data) => new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' }
  });
  try {
    const name = new URL(req.url).pathname.split('/').filter(Boolean).pop();
    if (!Object.hasOwn(routes, name)) return reply(404, { error: 'Route inconnue.' });
    if (req.method !== 'POST') return reply(405, { error: 'Utilisez POST.' });
    const body = await req.json().catch(() => ({}));
    return reply(200, await routes[name](body || {}));
  } catch (e) {
    if (e instanceof Fail) return reply(e.status, { error: e.message });
    console.error(e);
    return reply(500, { error: 'Erreur du serveur, réessayez.' });
  }
};
