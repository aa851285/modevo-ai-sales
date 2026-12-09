export default { async fetch(request, env) {
const headers={'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','x-frame-options':'DENY'};
if(!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length<16) return new Response('Setup required: configure ADMIN_PASSWORD secret (16+ characters).',{status:503});
const auth=request.headers.get('Authorization')||''; let valid=false; try {valid=atob(auth.slice(6))==='admin:'+env.ADMIN_PASSWORD && auth.startsWith('Basic ')}catch{}
if(!valid)return new Response('Login required',{status:401,headers:{'WWW-Authenticate':'Basic realm="Modevo Sales"','Cache-Control':'no-store'}});
if(!env.DB)return new Response('Setup required: bind D1 database as DB',{status:503});
await env.DB.prepare("CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY, business TEXT NOT NULL, email TEXT UNIQUE NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending')").run();
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
if(request.method==='POST'){
if(request.headers.get('Origin')!==new URL(request.url).origin)return new Response('Forbidden',{status:403});
const f=await request.formData(); const action=f.get('action');
if(action==='smtp_test'){
const result = code => Response.redirect(new URL('/?smtp=' + code, request.url), 303);
if (!env.SMTP_API_KEY || env.SMTP_API_KEY.length < 32) return result('missing-key');
const controller = new AbortController();
const timeout = setTimeout(() => controller.abort(), 60000);
try {
  const upstream = await fetch('https://modevodesign.com/modevo-sales-area/sales-api/send-email.php', {
    method: 'POST',
    headers: {'X-API-Key': env.SMTP_API_KEY, 'Content-Type': 'application/json'},
    body: '{}',
    redirect: 'manual',
    signal: controller.signal,
  });
  if (upstream.status >= 300 && upstream.status < 400) return result('redirect');
  if (!upstream.ok) return result(String(upstream.status));
  const data = await upstream.json().catch(error => {
    if (error instanceof SyntaxError) return null;
    throw error;
  });
  return result(data?.success === true ? 'ok' : 'unexpected');
} catch (error) {
  if (controller.signal.aborted) return result('timeout');
  console.error('SMTP endpoint request failed', error);
  return result('connection');
} finally {
  clearTimeout(timeout);
}
}
if(action==='bulk_import'){
let rows;try{rows=JSON.parse(String(f.get('leads')||''))}catch{return new Response('Invalid JSON',{status:400})}
if(!Array.isArray(rows)||rows.length>100||!rows.length)return new Response('Expected 1–100 leads',{status:400});
const values=rows.map(r=>['business','email','subject','body'].map(k=>typeof r?.[k]==='string'?r[k].trim():''));
for(const v of values){v[1]=v[1].toLowerCase();if(v.some(x=>!x||x.length>10000)||!/^\S+@\S+\.\S+$/.test(v[1]))return new Response('Invalid lead in batch',{status:400});}
const results=await env.DB.batch(values.map(v=>env.DB.prepare('INSERT OR IGNORE INTO leads (business,email,subject,body) VALUES (?,?,?,?)').bind(...v)));
const count=results.reduce((n,r)=>n+(r.meta?.changes||0),0);
return Response.redirect(new URL('/?imported='+count+'&skipped='+(values.length-count),request.url),303);
}
if(action==='add'){const vals=['business','email','subject','body'].map(k=>String(f.get(k)||'').trim()); vals[1]=vals[1].toLowerCase(); if(vals.some(v=>!v||v.length>10000)||!/^\S+@\S+\.\S+$/.test(vals[1]))return new Response('Invalid lead',{status:400}); await env.DB.prepare('INSERT OR IGNORE INTO leads (business,email,subject,body) VALUES (?,?,?,?)').bind(...vals).run();}
else if(['approved','rejected'].includes(action)){await env.DB.prepare("UPDATE leads SET status=? WHERE id=? AND status='pending'").bind(action,Number(f.get('id'))).run();}
return Response.redirect(new URL('/',request.url),303);
}
const {results}=await env.DB.prepare('SELECT * FROM leads ORDER BY id DESC LIMIT 200').all();
const smtpResult = new URL(request.url).searchParams.get('smtp') || '';
const smtpMessages = new Map([
  ['ok', 'SMTP accepted the test email. Check the Roundcube inbox.'],
  ['missing-key', 'Cloudflare is missing a valid SMTP_API_KEY secret.'],
  ['401', 'The PHP endpoint returned HTTP 401. Check that SMTP_API_KEY in Cloudflare matches api_key in smtp-config.php.'],
  ['404', 'The PHP endpoint returned HTTP 404. Check the URL and file location in cPanel.'],
  ['500', 'The PHP endpoint returned HTTP 500. Check the PHP error log in cPanel for a Modevo SMTP entry from this test.'],
  ['redirect', 'The PHP endpoint redirected the request. Check the endpoint URL and redirect rules.'],
  ['timeout', 'The PHP endpoint did not respond within 60 seconds. Check the PHP and SMTP logs in cPanel.'],
  ['connection', 'Cloudflare could not connect to the PHP endpoint. Check the Worker logs for the request error.'],
  ['unexpected', 'The PHP endpoint returned an unexpected response. Check the PHP error log in cPanel.'],
  ['failed', 'SMTP test failed. Run the test again to see the current error.'],
]);
const smtpMessage = smtpMessages.get(smtpResult) ??
  (/^[45][0-9]{2}$/.test(smtpResult) ? 'The PHP endpoint returned HTTP ' + smtpResult + '.' : '');
return new Response('<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><title>Modevo Sales</title><style>body{font:16px system-ui;background:#101827;color:#fff;max-width:900px;margin:auto;padding:20px}section,article{background:#202c40;padding:20px;border-radius:12px;margin:16px 0}input,textarea,button{box-sizing:border-box;width:100%;padding:12px;margin:6px 0;border-radius:6px;border:0;font:inherit}button{background:#ff914d;color:#111;font-weight:bold}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>MODEVO AI SALES</h1><p>Daily target: 20 leads · Customer email delivery disabled</p><section><h2>SMTP connection test</h2><p>Test sends only to info@modevodesign.com.</p>'+ (smtpMessage ? '<p>' + esc(smtpMessage) + '</p>' : '') +'<form method="post"><button name="action" value="smtp_test">Send Test Email</button></form></section><section><h2>Bulk import leads</h2><p>Paste a JSON array containing business, email, subject and body. Duplicate email addresses are skipped.</p>'+ (new URL(request.url).searchParams.has('imported')?'<p>Imported: '+esc(new URL(request.url).searchParams.get('imported'))+' · Skipped: '+esc(new URL(request.url).searchParams.get('skipped'))+'</p>':'') +'<form method="post"><textarea name="leads" rows="8" placeholder="Paste lead JSON here" required></textarea><button name="action" value="bulk_import">Import leads</button></form></section><section><h2>Add prospect</h2><form method="post"><input type="hidden" name="action" value="add"><input name="business" placeholder="Business name" required><input type="email" name="email" placeholder="Public business email" required><input name="subject" placeholder="Subject" required><textarea name="body" placeholder="Personalized email draft" required></textarea><button>Add lead</button></form></section><h2>Lead queue</h2>'+results.map(r=>'<article><h3>'+esc(r.business)+'</h3><p>'+esc(r.email)+' · '+esc(r.status)+'</p><strong>'+esc(r.subject)+'</strong><pre>'+esc(r.body)+'</pre>'+(r.status==='pending'?'<form method="post"><input type="hidden" name="id" value="'+r.id+'"><button name="action" value="approved">Approve draft</button><button name="action" value="rejected">Reject</button></form>':'')+'</article>').join('')+'</html>',{headers});
}};