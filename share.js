'use strict';
/* Shared mailbox viewer — READ ONLY.
   This separate page only decrypts an encrypted #share= link and shows that
   ONE mailbox: address, copy, refresh, OTP, inbox and reader.
   There is deliberately NO mailbox creation, NO mails list, NO account and
   NO navigation or link to any other site here. Opening this page without a
   valid code — or with the code cut/edited — shows only the plain
   "Invalid or expired share link" screen. Nothing is saved in this browser. */
const $ = id => document.getElementById(id);
const BLOCKED_DOMAINS = new Set();
const SUSPICIOUS = /$^/;
function saveStore(){} // read-only viewer: sessions live in memory only, never saved
function esc(s){
  return String(s ?? '').replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function toast(text, ms){
  const t = $('toast'); t.textContent = text; t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => { t.hidden = true; }, ms || 3000);
}
async function copyText(text, okMsg){
  let ok = false;
  try{ await navigator.clipboard.writeText(text); ok = true; }
  catch(e){
    try{
      const ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      ok = document.execCommand('copy'); ta.remove();
    }catch(err){ ok = false; }
  }
  toast(ok ? (okMsg || 'Copied ✓') : 'Copy failed — long-press to copy manually');
  return ok;
}

async function fetchJSON(url, opts = {}, timeoutMs = 20000){
  const ctrl = new AbortController();
  const h = setTimeout(() => ctrl.abort(), timeoutMs);
  try{
    const res = await fetch(url, Object.assign({}, opts, {signal: ctrl.signal}));
    const text = await res.text();
    let data = null; try{ data = JSON.parse(text); }catch(e){ /* non-JSON body */ }
    if(!res.ok){
      const detail = data && ((data.error && typeof data.error === 'object' ? data.error.message : data.error) || data.message || data.detail || data['hydra:description']);
      throw new Error(typeof detail === 'string' && detail ? detail : ('Server error (HTTP ' + res.status + ')'));
    }
    return data;
  }catch(e){
    if(e.name === 'AbortError') throw new Error('Host is slow / timed out — try again');
    if(e instanceof TypeError) throw new Error('Network problem — check your internet');
    throw e;
  } finally { clearTimeout(h); }
}
function stripHtml(html){
  if(!html) return '';
  try{
    const doc = new DOMParser().parseFromString(String(html), 'text/html');
    doc.querySelectorAll('script,style').forEach(n => n.remove());
    return (doc.body ? doc.body.textContent : '').replace(/[ \t]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
  }catch(e){ return String(html).replace(/<[^>]*>/g, ' ').trim(); }
}
function msgTime(m){
  const t = Date.parse(m.date || '');
  return Number.isNaN(t) ? 0 : t;
}
function formatDate(d){
  if(!d) return '';
  const t = new Date(d);
  if(Number.isNaN(t.getTime())) return String(d).slice(0, 24);
  const today = new Date().toDateString() === t.toDateString();
  return today ? t.toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'})
               : t.toLocaleDateString([], {day:'numeric', month:'short'}) + ' ' +
                 t.toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
}

/* ---------- OTP / link extraction (scored, fewer false positives) ---------- */
function extractCodes(text){
  if(!text) return [];
  const clean = String(text).replace(/\s+/g, ' ');
  const scored = new Map(); // code -> score
  const add = (code, score) => {
    if(!code) return;
    code = code.trim();
    if(code.length < 4 || code.length > 8) return;
    if(/^(19|20)\d\d$/.test(code)) return;                    // year
    if(/^\d{8}$/.test(code) && /^(19|20)/.test(code)) return; // YYYYMMDD date
    if(!/\d/.test(code)) return;
    scored.set(code, Math.max(scored.get(code) || 0, score));
  };
  let m;
  const kw = '(?:otp|one[- ]?time (?:code|password)|verification code|verify code|security code|passcode|pin code|confirmation code|login code|code is|code:|pin is)';
  const afterKw = new RegExp(kw + '[^A-Za-z0-9]{0,24}([A-Za-z0-9]{4,8})\\b', 'gi');
  while((m = afterKw.exec(clean))) add(m[1], 100);
  const beforeKw = /\b([0-9]{4,8})\b[^.\n]{0,30}?(?:is your|your)\s+(?:otp|code|verification|pin)/gi;
  while((m = beforeKw.exec(clean))) add(m[1], 95);
  const spaced = /(?:otp|code|pin)[^0-9]{0,24}((?:\d[ -]){3,7}\d)\b/gi;
  while((m = spaced.exec(clean))) add(m[1].replace(/[ -]/g, ''), 90);
  const spacedBefore = /\b((?:\d[ -]){3,7}\d)\b[^.\n]{0,30}?(?:otp|code|pin|verification)/gi;
  while((m = spacedBefore.exec(clean))) add(m[1].replace(/[ -]/g, ''), 88);
  if(!scored.size){
    const six = /\b([0-9]{6})\b/g;
    while((m = six.exec(clean))) add(m[1], 40);
  }
  return [...scored.entries()].sort((a, b) => b[1] - a[1]).slice(0, 4).map(e => e[0]);
}
function extractLinks(text){
  if(!text) return [];
  const urls = String(text).match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
  const cleaned = urls.map(u => u.replace(/[.,;:!?]+$/, ''));
  const good = cleaned.filter(u => /verify|confirm|activate|otp|auth|login|reset|sign-?in/i.test(u));
  return [...new Set(good)].slice(0, 3);
}

/* ---------- Providers ----------
   list(mb, {light:true}) returns summaries without fetching every body
   (used for saved-mailbox unread counts — much gentler on rate limits). */
const Providers = {
  tmf: {
    name: 'Temp-Mail-Free',
    note: 'Many domains. No password needed — the address itself opens the inbox, so keep it private and use a random username. Messages are cleaned by the host after about 7 days.',


    async list(mb){
      const d = await fetchJSON(
        `https://temp-mail-free.com/api/email/${encodeURIComponent(mb.domain)}/${encodeURIComponent(mb.username)}/?page=1&limit=50`,
        {}, 20000);
      return (d.emails || []).map(e => ({
        id: String(e.id),
        from: e.sender || e.from || 'Unknown',
        subject: e.subject || '(no subject)',
        date: e.time || e.date || e.created_at || '',
        text: e.body || e.text || stripHtml(e.html_body || e.html || ''),
        html: e.html_body || e.html || ''
      }));
    },

  },
  guerrilla: {
    name: 'Guerrilla Mail',
    note: 'Classic temp mail host. The same username works again later; old messages expire after about 1 hour on this host.',
    _bodyCache: new Map(),

    async session(username){
      const first = await fetchJSON('https://api.guerrillamail.com/ajax.php?f=get_email_address', {}, 15000);
      if(!first || !first.sid_token) throw new Error('Guerrilla Mail did not start a session');
      const set = await fetchJSON(
        `https://api.guerrillamail.com/ajax.php?f=set_email_user&email_user=${encodeURIComponent(username)}&sid_token=${encodeURIComponent(first.sid_token)}`,
        {}, 15000);
      if(!set || !set.email_addr) throw new Error('That username was rejected — try another');
      const actualUser = String(set.email_addr).split('@')[0];
      return {sid: set.sid_token || first.sid_token, address: set.email_addr, username: actualUser};
    },

    async list(mb, opts = {}){
      const fetchList = token => fetchJSON(
        `https://api.guerrillamail.com/ajax.php?f=get_email_list&offset=0&sid_token=${encodeURIComponent(token)}`,
        {}, 15000);
      let sid = mb.secret && mb.secret.sid;
      let d = null;
      if(sid){ try{ d = await fetchList(sid); }catch(e){ d = null; } }
      if(!d || !Array.isArray(d.list)){
        const s = await this.session(mb.username);
        mb.secret = Object.assign({}, mb.secret, {sid: s.sid});
        saveStore();
        sid = s.sid;
        d = await fetchList(sid);
      }
      const items = (d.list || []).filter(e => String(e.mail_id) !== '1'); // id 1 = host welcome mail
      const out = [];
      for(const e of items.slice(0, 25)){
        const id = String(e.mail_id);
        let full = this._bodyCache.get(mb.id + ':' + id) || null;
        if(!full && !opts.light){
          try{
            full = await fetchJSON(
              `https://api.guerrillamail.com/ajax.php?f=fetch_email&email_id=${encodeURIComponent(id)}&sid_token=${encodeURIComponent(sid)}`,
              {}, 15000);
            if(full && full.mail_body) this._bodyCache.set(mb.id + ':' + id, full);
          }catch(err){ full = null; }
        }
        const src = full || e;
        out.push({
          id,
          from: src.mail_from || e.mail_from || 'Unknown',
          subject: src.mail_subject || e.mail_subject || '(no subject)',
          date: src.mail_timestamp ? new Date(Number(src.mail_timestamp) * 1000).toISOString()
                                   : (src.mail_date || e.mail_date || ''),
          text: stripHtml(src.mail_body || src.mail_excerpt || e.mail_excerpt || ''),
          html: src.mail_body || ''
        });
      }
      return out;
    },

  }
};
function mailTmAdapter(base, name){
  return {
    name,
    note: 'Account-based host with password login (saved in your browser). Shown only when it has active domains.',
    _bodyCache: new Map(),


    async token(mb, force){
      if(!force && mb.secret && mb.secret.token) return mb.secret.token;
      if(!mb.secret || !mb.secret.password) throw new Error('Saved login missing for this mailbox');
      const tok = await fetchJSON(base + '/token', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({address: mb.address, password: mb.secret.password})}, 15000);
      mb.secret.token = tok.token; saveStore();
      return tok.token;
    },
    async list(mb, opts = {}){
      let token = await this.token(mb);
      let d;
      try{
        d = await fetchJSON(base + '/messages?page=1', {headers:{Authorization:'Bearer ' + token}}, 15000);
      }catch(e){
        token = await this.token(mb, true);
        d = await fetchJSON(base + '/messages?page=1', {headers:{Authorization:'Bearer ' + token}}, 15000);
      }
      const items = (d && d['hydra:member']) || [];
      const out = [];
      for(const it of items.slice(0, 25)){
        const id = String(it.id);
        let m = this._bodyCache.get(mb.id + ':' + id) || null;
        if(!m && !opts.light){
          try{
            m = await fetchJSON(base + '/messages/' + encodeURIComponent(id),
              {headers:{Authorization:'Bearer ' + token}}, 15000);
            this._bodyCache.set(mb.id + ':' + id, m);
          }catch(e){ m = null; }
        }
        if(m){
          out.push({id, from:(m.from && (m.from.address || m.from.name)) || 'Unknown',
            subject:m.subject || '(no subject)', date:m.createdAt || '',
            text:m.text || stripHtml((m.html || []).join('')), html:(m.html || []).join('')});
        }else{
          out.push({id, from:(it.from && it.from.address) || 'Unknown',
            subject:it.subject || '(no subject)', date:it.createdAt || '',
            text:it.intro || '', html:''});
        }
      }
      return out;
    },

  };
}
Providers.mailtm = mailTmAdapter('https://api.mail.tm', 'mail.tm');
Providers.mailgw = mailTmAdapter('https://api.mail.gw', 'mail.gw');
/* ---------- GrabMail network: grabmail.io / mixozia.com / linqmail.com ----------
   Public API, no key, CORS open (live-tested 2026-12-22). Address exists the
   moment mail arrives; anyone who knows the address can read it. 30-day retention. */
let grabDomainsCache = null;
function grabAdapter(domain){
  return {
    name: domain,
    note: 'GrabMail network host — zero setup, no password. Anyone who knows the address can read its inbox, so use a random username and keep it private. Messages are deleted after 30 days.',
    _bodyCache: new Map(),


    async list(mb, opts = {}){
      const d = await fetchJSON(
        'https://grabmail.io/api/v1/mailbox?address=' + encodeURIComponent(mb.address) + '&limit=50',
        {}, 15000);
      const out = [];
      for(const e of (d.messages || []).slice(0, 25)){
        const id = String(e.id);
        let full = this._bodyCache.get(mb.id + ':' + id) || null;
        if(!full && !opts.light){
          try{
            full = await fetchJSON(
              'https://grabmail.io/api/v1/message/' + encodeURIComponent(id) +
              '?mailbox=' + encodeURIComponent(mb.address), {}, 15000);
            if(full) this._bodyCache.set(mb.id + ':' + id, full);
          }catch(err){ full = null; }
        }
        const src = full || e;
        out.push({
          id,
          from: src.from || e.from || 'Unknown',
          subject: src.subject || e.subject || '(no subject)',
          date: src.date || e.date || '',
          text: src.text || stripHtml(src.html || ''),
          html: src.html || ''
        });
      }
      return out;
    },

  };
}
Providers.grabmail = grabAdapter('grabmail.io');
Providers.mixozia = grabAdapter('mixozia.com');
Providers.linqmail = grabAdapter('linqmail.com');

/* ---------- More tested hosts (live-tested 2026-12-22, CORS open, no API key) ----------
   Only hosts that answered from a browser origin are integrated. Offline hosts
   are never shown in the UI. Tokens/keys/passwords live only in mailbox.secret. */
function pickMsg(e, fallbackId){
  e = e || {};
  const fromObj = (e.from && typeof e.from === 'object') ? (e.from.name ? e.from.name + ' <' + (e.from.address || '') + '>' : e.from.address) : null;
  const html = e.html || e.html_body || e.body_html || e.htmlBody || '';
  const text = e.text || e.body_text || e.text_body || e.body || e.intro || e.snippet || e.preview || e.excerpt || '';
  return {
    id: String(e.id ?? e.message_id ?? e.mail_id ?? e.key ?? fallbackId ?? ''),
    from: fromObj || e.from || e.sender || e.mail_from || e.headerfrom || e.mailfrom || e.from_address || 'Unknown sender',
    subject: e.subject || e.mail_subject || '(no subject)',
    date: e.date || e.created_at || e.createdAt || e.received_at || e.receivedAt || e.time || e.timestamp || '',
    text: (typeof text === 'string' && text && !/<[a-z][\s\S]*>/i.test(text)) ? text : stripHtml(html || text || ''),
    html: typeof html === 'string' ? html : ''
  };
}
function msgArray(d){
  if(Array.isArray(d)) return d;
  if(!d || typeof d !== 'object') return [];
  return d.messages || d.emails || d.data || d.items || d.list || d.inbox || [];
}
const _domainCache = {};
function cachedDomains(key, url, extract){
  if(!_domainCache[key]){
    _domainCache[key] = fetchJSON(url, {}, 12000)
      .then(extract)
      .catch(e => { delete _domainCache[key]; throw e; });
  }
  return _domainCache[key];
}
async function fetchRetry(url, opts, timeoutMs){
  try{ return await fetchJSON(url, opts, timeoutMs); }
  catch(e){ await new Promise(r => setTimeout(r, 900)); return fetchJSON(url, opts, timeoutMs); }
}
function noDelete(){ throw new Error('This host does not allow deleting single messages here.'); }

/* maildrop.cc — public inbox, max 10 messages, cleared after 24h inactivity */
Providers.maildrop = {
  name: 'maildrop.cc',
  note: 'Public inbox — anyone who knows the address can read it, so use a random username. Keeps at most 10 messages; mailbox is cleared after about 24 hours of inactivity.',
  async _gql(query){
    const d = await fetchJSON('https://api.maildrop.cc/graphql',
      {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({query})}, 15000);
    if(d && d.errors && d.errors.length) throw new Error(d.errors[0].message || 'Host error');
    return (d && d.data) || {};
  },


  async list(mb, opts = {}){
    const box = JSON.stringify(mb.username);
    const fields = opts.light ? 'id date headerfrom mailfrom subject' : 'id date headerfrom mailfrom subject html data';
    const d = await this._gql(`{ inbox(mailbox:${box}) { ${fields} } }`);
    return (d.inbox || []).map(e => {
      const m = pickMsg(e);
      if(!m.text && e.data) m.text = stripHtml(String(e.data).split(/\r?\n\r?\n/).slice(1).join('\n'));
      return m;
    });
  },

};

/* inboxkitten.com — public inbox */
Providers.inboxkitten = {
  name: 'inboxkitten.com',
  note: 'Public inbox — anyone who knows the address can read it, so use a random username and copy OTPs quickly.',


  async list(mb, opts = {}){
    const d = await fetchJSON('https://inboxkitten.com/api/v1/mail/list?recipient=' + encodeURIComponent(mb.username), {}, 15000);
    const out = [];
    for(const e of msgArray(d).slice(0, 25)){
      const m = pickMsg(e, e.storage && e.storage.key);
      const key = e.storage && e.storage.region && e.storage.key ? e.storage.region + '-' + e.storage.key : null;
      if(key) m.id = key;
      if(!opts.light && key && !m.html){
        try{
          const res = await fetch('https://inboxkitten.com/api/v1/mail/getHtml?mailKey=' + encodeURIComponent(key));
          if(res.ok){ m.html = await res.text(); if(!m.text) m.text = stripHtml(m.html); }
        }catch(err){ /* summary is enough */ }
      }
      out.push(m);
    }
    return out;
  },

};

/* quicktempemail.pro — 24h inbox */
Providers.quicktemp = {
  name: 'quicktempemail.pro',
  note: 'Inbox expires after about 24 hours. Anyone who knows the address can read it unless locked, so use a random username.',


  async list(mb){
    const d = await fetchJSON('https://quicktempemail.pro/api/v1/inbox/' + encodeURIComponent(mb.address) + '/messages', {}, 15000);
    return msgArray(d).map(e => pickMsg(e));
  },

};

/* TempMailKey network — random address, private inbox key, ~24h */
function tempMailKeyAdapter(domain){
  return {
    name: domain, randomOnly: true,
    note: 'TempMailKey network. Random address with a private inbox key (saved in your browser). Inbox expires after about 24 hours; messages are deleted about 24 hours after arrival.',


    async list(mb, opts = {}){
      if(!mb.secret || !mb.secret.key) throw new Error('Saved inbox key missing for this mailbox');
      const auth = {headers:{Authorization:'Bearer ' + mb.secret.key}};
      const d = await fetchRetry('https://tempmailkey.com/api/v1/inbox', auth, 15000);
      const out = [];
      for(const e of msgArray(d).slice(0, 25)){
        let full = e;
        if(!opts.light && e.id && !e.text && !e.body && !e.html){
          try{ full = Object.assign({}, e, await fetchRetry('https://tempmailkey.com/api/v1/messages/' + encodeURIComponent(e.id), auth, 15000)); }
          catch(err){ full = e; }
        }
        out.push(pickMsg(full));
      }
      return out;
    },

  };
}
Providers.drumika = tempMailKeyAdapter('drumika.com');
Providers.quelano = tempMailKeyAdapter('quelano.com');
Providers.trunika = tempMailKeyAdapter('trunika.com');

/* EmailSuite network — account + password, host says addresses/mail are permanent */
function emailSuiteAdapter(domain){
  return {
    name: domain,
    note: 'EmailSuite network. Password-protected inbox (password saved in your browser). The host says addresses and mail are permanent; still copy important OTPs.',

    async _token(address, password){
      const tok = await fetchJSON('https://api.emailsuite.shop/api/v1/token',
        {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({address, password})}, 15000);
      const token = tok && (tok.token || tok.access_token);
      if(!token) throw new Error('Host did not return a login token');
      return token;
    },

    async list(mb, opts = {}){
      let token = mb.secret && mb.secret.token;
      const get = t => fetchJSON('https://api.emailsuite.shop/api/v1/messages?page=1&limit=30',
        {headers:{Authorization:'Bearer ' + t}}, 15000);
      let d;
      try{ if(!token) throw new Error('no token'); d = await get(token); }
      catch(e){
        if(!mb.secret || !mb.secret.password) throw new Error('Saved login missing for this mailbox');
        token = await this._token(mb.address, mb.secret.password);
        mb.secret.token = token; saveStore();
        d = await get(token);
      }
      const out = [];
      for(const e of msgArray(d).slice(0, 25)){
        let full = e;
        if(!opts.light && e.id && !e.text && !e.body && !e.html){
          try{ full = Object.assign({}, e, await fetchJSON('https://api.emailsuite.shop/api/v1/messages/' + encodeURIComponent(e.id),
            {headers:{Authorization:'Bearer ' + token}}, 15000)); }catch(err){ full = e; }
        }
        out.push(pickMsg(full));
      }
      return out;
    },

  };
}
Providers.emailsuite = emailSuiteAdapter('emailsuite.shop');
Providers.dropmails = emailSuiteAdapter('dropmails.net');
Providers.swiftoceans = emailSuiteAdapter('swiftoceans.com');

/* dazou network — private token inbox, 7 days */
function dazouAdapter(domain){
  return {
    name: domain,
    note: 'Private inbox opened only with its secret token (saved in your browser). Inbox lasts about 7 days, max 200 messages.',


    async list(mb, opts = {}){
      if(!mb.secret || !mb.secret.token) throw new Error('Saved inbox token missing for this mailbox');
      const base = 'https://dazou.top/api/inbox/' + encodeURIComponent(mb.secret.token);
      const d = await fetchJSON(base, {}, 15000);
      const out = [];
      for(const e of msgArray(d).slice(0, 25)){
        let full = e;
        if(!opts.light && e.id && !e.text && !e.body && !e.html){
          try{ full = Object.assign({}, e, await fetchJSON(base + '/messages/' + encodeURIComponent(e.id), {}, 15000)); }
          catch(err){ full = e; }
        }
        out.push(pickMsg(full));
      }
      return out;
    },

  };
}
Providers.dazoutop = dazouAdapter('dazou.top');
Providers.dazouxyz = dazouAdapter('dazou.xyz');

/* mailtempo.com — public inbox, host says 60-day retention */
Providers.mailtempo = {
  name: 'mailtempo.com',
  note: 'Public inbox — anyone who knows the address can read it, so use a random username. The host says mail is kept for about 60 days.',


  async list(mb, opts = {}){
    const base = 'https://www.mailtempo.com/api/v1/inboxes/' + encodeURIComponent(mb.domain) + '/' + encodeURIComponent(mb.username);
    const d = await fetchJSON(base, {}, 15000);
    const out = [];
    for(const e of msgArray(d).slice(0, 25)){
      let full = e;
      if(!opts.light && e.id && !e.text && !e.body && !e.html){
        try{ full = Object.assign({}, e, await fetchJSON(base + '/messages/' + encodeURIComponent(e.id), {}, 15000)); }
        catch(err){ full = e; }
      }
      out.push(pickMsg(full));
    }
    return out;
  },

};

/* tempmo.com — random address, public inbox, mail kept ~24h */
Providers.tempmo = {
  name: 'tempmo.com', randomOnly: true,
  note: 'Random address only. Public inbox — anyone who knows the address can read it. Mail is kept for about 24 hours.',


  async list(mb){
    const d = await fetchJSON('https://tempmo.com/api/inbox/' + encodeURIComponent(mb.address), {}, 15000);
    return msgArray(d).map(e => pickMsg(e));
  },

};

/* mailnoxa.com — random address, private token, only ~10 minutes */
Providers.mailnoxa = {
  name: 'mailnoxa.com', randomOnly: true,
  note: 'Random address with a private token (saved in your browser). Very short life: about 10 minutes — use it immediately for one OTP.',


  async list(mb){
    if(!mb.secret || !mb.secret.token || !mb.secret.inboxId) throw new Error('Saved inbox token missing for this mailbox');
    const d = await fetchJSON('https://api.mailnoxa.com/api/v1/inboxes/' + encodeURIComponent(mb.secret.inboxId) + '/messages',
      {headers:{Authorization:'Bearer ' + mb.secret.token}}, 15000);
    return msgArray(d).map(e => pickMsg(e));
  },

};

/* Inbini — random address on a clean domain, private token, 7 days */
Providers.inbini = {
  name: 'Inbini', randomOnly: true,
  note: 'Random address with a private token (saved in your browser), kept for about 7 days. The exact domain is shown in your address after creation.',


  async list(mb){
    if(!mb.secret || !mb.secret.token || !mb.secret.inboxId) throw new Error('Saved inbox token missing for this mailbox');
    const d = await fetchJSON('https://inbini.com/api/v1/inboxes/' + encodeURIComponent(mb.secret.inboxId) + '/messages',
      {headers:{Authorization:'Bearer ' + mb.secret.token}}, 15000);
    return msgArray(d).map(e => pickMsg(e));
  },

};

/* Temp-Mail-Free network domains as their own selectable hosts */
function tmfDomainAdapter(domain){
  return {
    name: domain,
    note: 'Temp-Mail-Free network host. No password — anyone who knows the address can read its inbox, so use a random username. Messages are cleaned by the host after about 7 days.',


    list(mb, opts){ return Providers.tmf.list(mb, opts); },

  };
}
Providers.cloudpostmail = tmfDomainAdapter('cloudpostmail.xyz');
Providers.intopwa = tmfDomainAdapter('intopwa.net');
Providers.trazeco = tmfDomainAdapter('trazeco.com');
Providers.inbierto = tmfDomainAdapter('inbierto.com');
Providers.velafi = tmfDomainAdapter('velafi.com');



/* ---------- Decrypt the share link (same AES-GCM format as the sender) ---------- */
function b64urlDecode(str){
  if(!/^[A-Za-z0-9_-]+$/.test(str)) throw new Error('bad encoding');
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for(let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function decryptShareToken(token){
  const parts = String(token || '').split('.');
  if(parts.length !== 4 || parts[0] !== 'v1') throw new Error('bad link');
  if(!window.crypto || !crypto.subtle) throw new Error('no crypto');
  const iv = b64urlDecode(parts[1]);
  const ct = b64urlDecode(parts[2]);
  const rawKey = b64urlDecode(parts[3]);
  if(iv.length !== 12 || rawKey.length !== 32) throw new Error('bad link');
  const key = await crypto.subtle.importKey('raw', rawKey, {name:'AES-GCM'}, false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({name:'AES-GCM', iv}, key, ct); // throws if cut/edited
  const payload = JSON.parse(new TextDecoder().decode(plain));
  const address = String((payload && payload.address) || '').trim().toLowerCase();
  if(!payload || !Providers[payload.provider] || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(address))
    throw new Error('bad payload');
  const at = address.lastIndexOf('@');
  return {
    id: 'shared',
    provider: payload.provider,
    address,
    username: String(payload.username || address.slice(0, at)),
    domain: String(payload.domain || address.slice(at + 1)),
    label: String(payload.label || '').slice(0, 60),
    secret: (payload.secret && typeof payload.secret === 'object') ? payload.secret : {}
  };
}

/* ---------- Mailbox-only view ---------- */
let mailbox = null;
let messages = [];
let messagesLoaded = false;
let currentReader = null;
let refreshSeq = 0;
let refreshing = false;
let inboxRenderSig = '';
const readIds = new Set(); // in memory only — nothing is saved in this browser

function showInvalid(){
  mailbox = null;
  $('mailboxView').hidden = true;
  const screen = $('shareScreen');
  screen.hidden = false;
  $('shareScreenIcon').textContent = '⛔';
  $('shareScreenTitle').textContent = 'Invalid or expired share link';
  $('shareScreenText').textContent =
    'This link is incomplete, edited or no longer valid, so no mailbox can be opened from it. ' +
    'Ask the sender to share the full original link again.';
  document.title = 'Invalid or expired share link';
}
function senderName(from){
  const s = String(from || 'Unknown sender').trim();
  const m = s.match(/^"?([^"<]+?)"?\s*</);
  return (m ? m[1].trim() : s) || 'Unknown sender';
}
async function refreshInbox(silent){
  if(!mailbox) return;
  if(refreshing && silent) return;
  const seq = ++refreshSeq;
  refreshing = true;
  if(!silent) $('pollInfo').textContent = 'Checking…';
  try{
    const list = await Providers[mailbox.provider].list(mailbox);
    if(seq !== refreshSeq || !mailbox) return;
    list.sort((a, b) => msgTime(b) - msgTime(a));
    const known = new Set(messages.map(m => m.id));
    const arrived = messagesLoaded ? list.filter(m => !known.has(m.id)) : [];
    messages = list; messagesLoaded = true;
    inboxRenderSig = '';
    renderInbox();
    $('pollInfo').textContent = 'Auto-checks every 8s · last ' +
      new Date().toLocaleTimeString([], {hour:'2-digit', minute:'2-digit', second:'2-digit'});
    if(arrived.length){
      const withCode = arrived.map(m => extractCodes(m.subject + '\n' + m.text)[0]).find(Boolean);
      toast(withCode ? '🔑 OTP arrived: ' + withCode : '📩 New email arrived!');
      if(navigator.vibrate) navigator.vibrate(120);
    }
  }catch(e){
    if(seq !== refreshSeq || !mailbox) return;
    $('pollInfo').textContent = '⚠ Inbox check failed: ' + e.message + ' (auto-retrying)';
    if(!messagesLoaded){
      $('inboxList').innerHTML =
        '<div class="empty"><span class="empty-icon">⚠️</span>Could not load this inbox.<br>' +
        esc(e.message) + '<br><br><button class="btn primary small" id="retryBtn" type="button">↻ Try again</button></div>';
      const rb = $('retryBtn'); if(rb) rb.onclick = () => { showSkeleton(); refreshInbox(); };
    }
  } finally {
    if(seq === refreshSeq) refreshing = false;
  }
}
function showSkeleton(){
  $('inboxList').innerHTML = '<div class="skeleton" aria-label="Loading inbox"><div class="skel"></div><div class="skel"></div><div class="skel"></div></div>';
}
function renderInbox(){
  const q = ($('searchInput').value || '').trim().toLowerCase();
  $('searchClear').hidden = !q;
  let shown = messages.filter(m => !q || (m.from + ' ' + m.subject + ' ' + m.text).toLowerCase().includes(q));
  shown = shown.slice().sort((a, b) => msgTime(b) - msgTime(a));
  const otpIdx = shown.findIndex(m => extractCodes(m.subject + '\n' + m.text).length);
  if(otpIdx > 0){ const [otpMail] = shown.splice(otpIdx, 1); shown.unshift(otpMail); }
  const unread = messages.filter(m => !readIds.has(m.id)).length;
  $('unreadBadge').hidden = !unread;
  $('unreadBadge').textContent = unread + ' new';
  $('markReadBtn').hidden = !unread;
  renderOtpBanner();
  const sig = q + '|' + shown.map(m => m.id + (readIds.has(m.id) ? 'r' : 'u')).join(',');
  if(sig === inboxRenderSig) return;
  inboxRenderSig = sig;
  if(!shown.length){
    $('inboxList').innerHTML = q
      ? '<div class="empty"><span class="empty-icon">🔍</span>No mail matches “' + esc(q) + '”.</div>'
      : '<div class="empty"><span class="empty-icon">📭</span>No email yet.<br>New mail and OTP codes will show here automatically.</div>';
    return;
  }
  $('inboxList').innerHTML = shown.map((m, i) => {
    const codes = extractCodes(m.subject + '\n' + m.text);
    const isOtp = i === 0 && codes.length;
    const unreadMail = !readIds.has(m.id);
    const snippet = (m.text || '').replace(/\s+/g, ' ').trim().slice(0, 140);
    return `<button class="mail-item inbox-item ${unreadMail ? 'unread' : ''} ${isOtp ? 'otp-mail' : ''}" data-id="${esc(m.id)}" type="button"
        aria-label="${unreadMail ? 'Unread. ' : ''}From ${esc(senderName(m.from))}. ${esc(m.subject)}">
      <span class="avatar" aria-hidden="true">${esc(senderName(m.from).charAt(0).toUpperCase() || '?')}</span>
      <span class="mail-body">
        <span class="mail-top"><span class="from">${unreadMail ? '<span class="unread-dot" aria-hidden="true"></span>' : ''}${esc(senderName(m.from))}</span>
        <span class="when">${esc(formatDate(m.date))}</span></span>
        <span class="subj">${esc(m.subject)}</span>
        <span class="prev">${esc(snippet)}</span>
        ${codes.length ? `<span class="code-row"><span class="code-chip">🔑 OTP ${esc(codes[0])}</span>${isOtp ? '<span class="otp-tag">Latest OTP</span>' : ''}</span>` : ''}
      </span>
    </button>`;
  }).join('');
  $('inboxList').querySelectorAll('.mail-item').forEach(el =>
    el.addEventListener('click', () => openMessage(el.dataset.id)));
}
function renderOtpBanner(){
  let best = null;
  for(const m of messages){
    const codes = extractCodes(m.subject + '\n' + m.text);
    if(codes.length){
      best = {code: codes[0], from: m.from, date: m.date,
              links: extractLinks(m.text + ' ' + stripHtml(m.html))};
      break;
    }
  }
  if(best){
    $('otpCard').hidden = false;
    $('otpCode').textContent = best.code;
    $('otpFrom').textContent = 'From ' + best.from + (best.date ? ' · ' + formatDate(best.date) : '');
    $('copyOtpBtn').onclick = () => copyText(best.code, 'OTP copied ✓');
  }else{
    $('otpCard').hidden = true;
  }
  const links = best ? best.links : [];
  if(links.length){
    $('linkCard').hidden = false;
    $('linkCard').innerHTML = '<span class="label">🔗 Verification link</span>' +
      links.map(u => `<a class="btn ghost small" href="${esc(u)}" target="_blank" rel="noopener noreferrer">Open link ↗</a>`).join('');
  }else{
    $('linkCard').hidden = true;
  }
}
function openMessage(id){
  const m = messages.find(x => x.id === id);
  if(!m || !mailbox) return;
  currentReader = m;
  readIds.add(m.id);
  inboxRenderSig = ''; renderInbox();
  $('readerSubject').textContent = m.subject;
  $('readerMeta').innerHTML =
    '<span><b>From:</b> ' + esc(m.from) + '</span>' +
    '<span><b>Subject:</b> ' + esc(m.subject) + '</span>' +
    (m.date ? '<span><b>Date:</b> ' + esc(formatDate(m.date)) + '</span>' : '') +
    '<span><b>To:</b> ' + esc(mailbox.address) + '</span>';
  const codes = extractCodes(m.subject + '\n' + m.text);
  const links = extractLinks(m.text + ' ' + stripHtml(m.html));
  $('readerOtp').innerHTML =
    (codes.length ? `<div class="reader-otp"><span class="otp-code">${esc(codes[0])}</span>
      <button class="btn primary" id="readerCopyOtp" type="button">Copy OTP</button></div>` : '') +
    (links.length ? '<div class="row wrap">' + links.map(u =>
      `<a class="btn ghost small" href="${esc(u)}" target="_blank" rel="noopener noreferrer">Open verification link ↗</a>`).join('') + '</div>' : '');
  const rc = $('readerCopyOtp');
  if(rc) rc.onclick = () => copyText(codes[0], 'OTP copied ✓');
  $('readerText').textContent = m.text || '(empty message)';
  setReaderView(m.html ? 'html' : 'text', m);
  $('readerModal').hidden = false;
  document.body.classList.add('modal-open');
  $('readerClose').focus();
}
function setReaderView(view, m){
  const hasHtml = !!(m && m.html);
  const showHtml = view === 'html' && hasHtml;
  $('readerText').hidden = showHtml;
  $('readerHtml').hidden = !showHtml;
  $('readerTextBtn').classList.toggle('active', !showHtml);
  $('readerHtmlBtn').classList.toggle('active', showHtml);
  $('readerHtmlBtn').disabled = !hasHtml;
  $('readerHtmlBtn').title = hasHtml ? '' : 'This email has no HTML version';
  if(showHtml && $('readerHtml').dataset.forId !== m.id){
    $('readerHtml').srcdoc = m.html;
    $('readerHtml').dataset.forId = m.id;
  }
}
function closeReader(){
  $('readerModal').hidden = true;
  document.body.classList.remove('modal-open');
  currentReader = null;
}

/* ---------- Wire up (mailbox controls only) ---------- */
$('copyBtn').onclick = () => { if(mailbox) copyText(mailbox.address, 'Address copied ✓'); };
$('refreshBtn').onclick = () => refreshInbox();
$('inboxRefreshBtn').onclick = () => refreshInbox();
$('searchInput').addEventListener('input', renderInbox);
$('searchClear').onclick = () => { $('searchInput').value = ''; renderInbox(); $('searchInput').focus(); };
$('markReadBtn').onclick = () => {
  messages.forEach(m => readIds.add(m.id));
  inboxRenderSig = ''; renderInbox();
  toast('All mail marked as read ✓');
};
$('readerClose').onclick = closeReader;
$('readerModal').addEventListener('click', e => { if(e.target === $('readerModal')) closeReader(); });
$('readerTextBtn').onclick = () => setReaderView('text', currentReader);
$('readerHtmlBtn').onclick = () => setReaderView('html', currentReader);
document.addEventListener('keydown', e => {
  if(e.key === 'Escape' && !$('readerModal').hidden) closeReader();
});
window.addEventListener('hashchange', () => location.reload()); // edited link re-checks from scratch
setInterval(() => { if(!document.hidden && mailbox) refreshInbox(true); }, 8000);
document.addEventListener('visibilitychange', () => {
  if(!document.hidden && mailbox) refreshInbox(true);
});

/* ---------- Boot: valid encrypted code = this one mailbox; anything else = invalid page ---------- */
(async function boot(){
  const match = location.hash.match(/^#share=(.+)$/);
  if(!match){ showInvalid(); return; }
  try{
    mailbox = await decryptShareToken(decodeURIComponent(match[1]));
  }catch(e){
    showInvalid();
    return;
  }
  $('shareScreen').hidden = true;
  $('mailboxView').hidden = false;
  document.title = mailbox.address + ' — Shared mailbox';
  $('activeAddress').textContent = mailbox.address;
  $('activeMeta').textContent = 'Shared mailbox · ' + Providers[mailbox.provider].name +
    ' · this link opens only this mailbox';
  showSkeleton();
  refreshInbox();
})();

/* Small read-only surface for automated tests. */
window.SharedMailbox = {
  decryptShareToken,
  get mailbox(){ return mailbox; },
  get messages(){ return messages; },
  Providers
};
