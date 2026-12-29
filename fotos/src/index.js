// LaRandom: buzón y galería privada de las fotos de la farola.
// POST /foto  → la gente envía su Polaroid (solo desde larandom.xyz)
// GET  /      → galería privada, con contraseña (secreto CLAVE en Cloudflare). Sin CLAVE no se abre a nadie.
// Cada foto entra como PENDIENTE («f/…»). Al aprobarla se hace una copia pública («si/…»), y solo esas copias se ven en la web:
// GET /vuestras → lista de aprobadas · GET /p/ID → una foto aprobada
const WEB = ['https://www.larandom.xyz', 'https://larandom.xyz'];
const MAX = 400 * 1024;
const ID = /^[0-9]{13}-[0-9a-f-]{36}$/;
const SEGURO = { 'cache-control': 'private, no-store', 'x-robots-tag': 'noindex, nofollow', 'x-content-type-options': 'nosniff', 'referrer-policy': 'same-origin', 'x-frame-options': 'DENY' };
const txt = (s, status, h = {}) => new Response(s, { status, headers: { 'content-type': 'text/plain; charset=utf-8', ...SEGURO, ...h } });

const tipo = b => b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff ? 'image/jpeg'
  : String.fromCharCode(...b.slice(0, 4)) === 'RIFF' && String.fromCharCode(...b.slice(8, 12)) === 'WEBP' ? 'image/webp' : null;

async function iguales(a, b) {
  const e = new TextEncoder(), [x, y] = await Promise.all([a, b].map(s => crypto.subtle.digest('SHA-256', e.encode(s))));
  const p = new Uint8Array(x), q = new Uint8Array(y); let d = 0; for (let i = 0; i < p.length; i++) d |= p[i] ^ q[i]; return d === 0;
}

async function entrar(req, env, ip) {
  if (!env.CLAVE || env.CLAVE.length < 10) return txt('La galería está cerrada: falta poner la contraseña (CLAVE, 10 caracteres o más) en Cloudflare.', 503);
  const pide = () => txt('Contraseña necesaria.', 401, { 'www-authenticate': 'Basic realm="Fotos LaRandom", charset="UTF-8"' });
  const m = /^Basic (.+)$/.exec(req.headers.get('authorization') || ''); if (!m) return pide();
  let c = ''; try { c = new TextDecoder().decode(Uint8Array.from(atob(m[1]), x => x.charCodeAt(0))) } catch { return pide() }
  if (await iguales(c.slice(c.indexOf(':') + 1), env.CLAVE)) return null;
  const { success } = await env.INTENTOS.limit({ key: ip });
  return success ? pide() : txt('Demasiados intentos. Espera un minuto.', 429);
}

async function recibir(req, env, ip) {
  const o = req.headers.get('origin'); if (!WEB.includes(o)) return txt('No permitido.', 403);
  const cors = { 'access-control-allow-origin': o, vary: 'Origin' }, r = (ok, s) => Response.json({ ok }, { status: s, headers: { ...cors, ...SEGURO } });
  if (+(req.headers.get('content-length') || 0) > MAX + 4096) return r(false, 413);
  if (!(await env.ENVIOS.limit({ key: ip })).success) return r(false, 429);
  let f; try { f = (await req.formData()).get('foto') } catch { return r(false, 400) }
  if (!f || typeof f === 'string') return r(false, 400);
  if (f.size > MAX) return r(false, 413);
  const b = await f.arrayBuffer(), t = tipo(new Uint8Array(b, 0, Math.min(12, b.byteLength))); if (!t) return r(false, 415);
  // la clave va al revés en el tiempo: la lista sale de la más nueva a la más antigua
  const ms = Date.now(); await env.FOTOS.put(`f/${9999999999999 - ms}-${crypto.randomUUID()}`, b, { metadata: { ms, t, n: b.byteLength } });
  return r(true, 201);
}

// lista pública: se rehace como mucho cada 10 minutos, o cuando apruebas o retiras una
async function vuestras(req, env) {
  let v = await env.FOTOS.get('publicas', 'json');
  if (!v || Date.now() - v.hecha > 6e5) {
    const l = await env.FOTOS.list({ prefix: 'si/', limit: 60 });
    v = { hecha: Date.now(), ids: l.keys.map(k => k.name.slice(3)) }; await env.FOTOS.put('publicas', JSON.stringify(v));
  }
  const o = req.headers.get('origin');
  return Response.json(v.ids, { headers: { 'cache-control': 'public, max-age=60', 'x-robots-tag': 'noindex', vary: 'Origin', ...(WEB.includes(o) ? { 'access-control-allow-origin': o } : {}) } });
}

export default {
  async fetch(req, env) {
    const u = new URL(req.url), ip = req.headers.get('cf-connecting-ip') || 'x';
    if (u.pathname === '/foto' && req.method === 'POST') return recibir(req, env, ip);
    if (req.method === 'GET' && u.pathname === '/vuestras') return vuestras(req, env);
    if (req.method === 'GET' && u.pathname.startsWith('/p/')) {
      const id = u.pathname.slice(3); if (!ID.test(id)) return txt('No está.', 404);
      const { value, metadata } = await env.FOTOS.getWithMetadata('si/' + id, 'stream');
      return value ? new Response(value, { headers: { 'content-type': metadata.t, 'cache-control': 'public, max-age=3600', 'x-content-type-options': 'nosniff', 'x-robots-tag': 'noindex' } }) : txt('No está.', 404);
    }
    const no = await entrar(req, env, ip); if (no) return no;
    if (u.pathname === '/' && req.method === 'GET') {
      const n = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(12))));
      return new Response(GALERIA.replaceAll('%N%', n), { headers: { 'content-type': 'text/html; charset=utf-8', ...SEGURO, 'content-security-policy': `default-src 'none'; img-src 'self' blob:; connect-src 'self'; style-src 'nonce-${n}'; script-src 'nonce-${n}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` } });
    }
    if (u.pathname === '/lista' && req.method === 'GET') {
      const si = u.searchParams.get('si') ? 'si/' : 'f/', l = await env.FOTOS.list({ prefix: si, limit: 1000, cursor: u.searchParams.get('c') || undefined });
      return Response.json({ fotos: l.keys.map(k => ({ id: k.name.slice(si.length), ...k.metadata })), sigue: l.list_complete ? null : l.cursor }, { headers: SEGURO });
    }
    const id = u.pathname.startsWith('/f/') && u.pathname.slice(3);
    if (id && ID.test(id)) {
      if (req.method === 'GET') { const { value, metadata } = await env.FOTOS.getWithMetadata('f/' + id, 'stream'); return value ? new Response(value, { headers: { ...SEGURO, 'content-type': metadata.t, 'cache-control': 'private, max-age=3600' } }) : txt('No está.', 404) }
      if (['PUT', 'PATCH', 'DELETE'].includes(req.method)) { // PUT: aprobar · PATCH: retirar de la web · DELETE: borrar del todo
        if (req.headers.get('origin') !== u.origin) return txt('No permitido.', 403);
        if (req.method === 'PUT') { const { value, metadata } = await env.FOTOS.getWithMetadata('f/' + id, 'arrayBuffer'); if (!value) return txt('No está.', 404); await env.FOTOS.put('si/' + id, value, { metadata }) }
        else { await env.FOTOS.delete('si/' + id); if (req.method === 'DELETE') await env.FOTOS.delete('f/' + id) }
        await env.FOTOS.delete('publicas'); return new Response(null, { status: 204, headers: SEGURO });
      }
    }
    return txt('No está.', 404);
  }
};

const GALERIA = `<!doctype html><html lang="es"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fotos LaRandom</title>
<style nonce="%N%">
*{box-sizing:border-box}body{margin:0;background:#000;color:#f4f3ee;font:700 15px/1.4 Overpass,Helvetica,Arial,sans-serif}
header{position:sticky;top:0;z-index:1;display:flex;flex-wrap:wrap;gap:8px 20px;align-items:center;justify-content:space-between;padding:14px 20px;background:#000}
h1{margin:0;font-size:18px;color:#c2f53d}#n{font-weight:400}
button{min-height:44px;padding:0 14px;border:0;border-radius:4px;background:#222;color:inherit;font:inherit;cursor:pointer}#z{background:#c2f53d;color:#0b0b0b}button:disabled{opacity:.5;cursor:default}
:focus-visible{outline:2px solid #c2f53d;outline-offset:3px}
main{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,230px),1fr));gap:28px 20px;padding:10px 20px 60px}
figure{margin:0}figure img{display:block;width:100%;aspect-ratio:880/1074;background:#151515}figcaption{padding:8px 0;font-weight:400}figure div{display:flex;flex-wrap:wrap;gap:8px}figure button{flex:1}figure .ap{flex:1 0 100%;background:#c2f53d;color:#0b0b0b}.web .ap{background:#222;color:inherit}.web img{outline:3px solid #c2f53d}.web figcaption::after{content:' · En la web';color:#c2f53d;font-weight:700}
nav{display:flex;gap:8px;padding:0 20px 12px}nav button[aria-pressed=true]{background:#f4f3ee;color:#0b0b0b}.pend .web,.apro figure:not(.web){display:none}
.si{background:#e3261b}#v{padding:20px;font-weight:400}
</style>
<header><h1>Fotos de la farola</h1><span id="n" aria-live="polite">Cargando…</span><button id="z" disabled>Descargar todas</button></header><p id="v" hidden>Todavía no hay fotos. Las nuevas pueden tardar un minuto en salir aquí.</p><nav aria-label="Filtrar"><button data-v="" aria-pressed="true">Todas</button><button data-v="pend" aria-pressed="false">Pendientes</button><button data-v="apro" aria-pressed="false">En la web</button></nav><main></main>
<script nonce="%N%">
const $=s=>document.querySelector(s),L=[];
const nombre=f=>{const d=new Date(f.ms),p=x=>String(x).padStart(2,'0');return 'larandom_'+d.getFullYear()+'-'+p(d.getMonth()+1)+'-'+p(d.getDate())+'_'+p(d.getHours())+'-'+p(d.getMinutes())+'_'+f.id.slice(-6)+(f.t==='image/webp'?'.webp':'.jpg')};
const baja=(b,n)=>{const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=n;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2e4)};
const cuenta=()=>{const mb=L.reduce((s,f)=>s+f.n,0)/1048576;$('#n').textContent=L.length+(L.length===1?' foto':' fotos')+' · '+L.filter(f=>!f.si).length+' por aprobar · '+mb.toLocaleString('es',{maximumFractionDigits:1})+' MB de 1.000';$('#v').hidden=!!L.length;$('#z').disabled=!L.length};
function pinta(f){const g=document.createElement('figure'),i=new Image(),c=document.createElement('figcaption'),d=document.createElement('div'),b=document.createElement('button'),x=document.createElement('button'),a=document.createElement('button');
 const est=()=>{g.className=f.si?'web':'';a.textContent=f.si?'Quitar de la web':'Aprobar para la web'};a.className='ap';est();a.onclick=async()=>{a.disabled=true;const r=await fetch(i.src,{method:f.si?'PATCH':'PUT'}).catch(()=>0);a.disabled=false;if(r.ok){f.si=!f.si;est();cuenta()}else a.textContent='No se ha podido. Repetir'};
 i.loading='lazy';i.src='/f/'+f.id;c.textContent=new Date(f.ms).toLocaleString('es',{dateStyle:'medium',timeStyle:'short'});i.alt='Foto del '+c.textContent;b.textContent='Descargar';x.textContent='Borrar';
 b.onclick=async()=>{const r=await fetch(i.src);r.ok?baja(await r.blob(),nombre(f)):b.textContent='No se ha podido'};let t;
 x.onclick=async()=>{if(!x.className){x.className='si';x.textContent='¿Seguro?';t=setTimeout(()=>{x.className='';x.textContent='Borrar'},4e3);return}clearTimeout(t);x.disabled=true;const r=await fetch(i.src,{method:'DELETE'}).catch(()=>0);if(r.ok){g.remove();L.splice(L.indexOf(f),1);cuenta()}else{x.disabled=false;x.className='';x.textContent='No se ha podido'}};
 d.append(a,b,x);g.append(i,c,d);$('main').append(g)}
const T=Array.from({length:256},(_,n)=>{for(let k=0;k<8;k++)n=n&1?0xedb88320^n>>>1:n>>>1;return n>>>0}),crc=u=>{let c=~0;for(const b of u)c=T[(c^b)&255]^c>>>8;return ~c>>>0};
function zip(fs){const o=[],ce=[];let p=0;for(const{n,u}of fs){const e=new TextEncoder().encode(n),h=new DataView(new ArrayBuffer(26)),k=crc(u);h.setUint16(0,20,true);h.setUint16(2,2048,true);h.setUint16(8,33,true);h.setUint32(10,k,true);h.setUint32(14,u.length,true);h.setUint32(18,u.length,true);h.setUint16(22,e.length,true);
  const H=new Uint8Array(h.buffer);o.push(new Uint8Array([80,75,3,4]),H,e,u);const t=new DataView(new ArrayBuffer(16));t.setUint32(12,p,true);ce.push(new Uint8Array([80,75,1,2,20,0]),H,new Uint8Array(t.buffer).slice(2),e);p+=30+e.length+u.length}
 const s=ce.reduce((a,x)=>a+x.length,0),f=new DataView(new ArrayBuffer(22));f.setUint32(0,0x06054b50,true);f.setUint16(8,fs.length,true);f.setUint16(10,fs.length,true);f.setUint32(12,s,true);f.setUint32(16,p,true);return new Blob([...o,...ce,f],{type:'application/zip'})}
$('#z').onclick=async e=>{const b=e.target;b.disabled=true;const fs=[];let mal=0;for(const f of [...L]){b.textContent='Preparando '+(fs.length+mal+1)+' de '+L.length;try{const r=await fetch('/f/'+f.id);if(!r.ok)throw 0;fs.push({n:nombre(f),u:new Uint8Array(await r.arrayBuffer())})}catch{mal++}}
 if(fs.length)baja(zip(fs),'fotos-larandom.zip');b.textContent=mal?'Han faltado '+mal+'. Repetir':'Descargar todas';b.disabled=false};
for(const b of document.querySelectorAll('nav button'))b.onclick=()=>{$('main').className=b.dataset.v;for(const o of document.querySelectorAll('nav button'))o.setAttribute('aria-pressed',o===b)};
(async()=>{try{const S=new Set();let c='';do{const j=await(await fetch('/lista?si=1&c='+encodeURIComponent(c))).json();for(const f of j.fotos)S.add(f.id);c=j.sigue}while(c);c='';do{const r=await fetch('/lista?c='+encodeURIComponent(c));if(!r.ok)throw 0;const j=await r.json();for(const f of j.fotos){f.si=S.has(f.id);L.push(f);pinta(f)}c=j.sigue}while(c);cuenta()}catch{$('#n').textContent='No se han podido cargar. Recarga la página.'}})();
</script></html>`;
