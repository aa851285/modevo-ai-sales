const deliveryLabels = new Map([
  ['email.sent', 'Sent by Resend'],
  ['email.delivered', 'Delivered'],
  ['email.delivery_delayed', 'Delivery delayed'],
  ['email.bounced', 'Bounced'],
  ['email.complained', 'Spam complaint'],
  ['email.failed', 'Delivery failed'],
  ['email.suppressed', 'Suppressed by Resend'],
]);

const createDeliveryEvents = `CREATE TABLE IF NOT EXISTS delivery_events (
  event_id TEXT PRIMARY KEY, message_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at INTEGER NOT NULL
)`;
const createDeliveryIndex = `CREATE INDEX IF NOT EXISTS delivery_events_message_time
  ON delivery_events (message_id, occurred_at DESC)`;
const createLeads = "CREATE TABLE IF NOT EXISTS leads (id INTEGER PRIMARY KEY, business TEXT NOT NULL, email TEXT UNIQUE NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending')";
const createLeadMessages = `CREATE TABLE IF NOT EXISTS lead_messages (
  lead_id INTEGER PRIMARY KEY, message_id TEXT NOT NULL UNIQUE, accepted_at INTEGER NOT NULL
)`;

const createOptOuts = `CREATE TABLE IF NOT EXISTS lead_opt_outs (
  email TEXT PRIMARY KEY COLLATE NOCASE, opted_out_at INTEGER NOT NULL
)`;
const createLeadReplies = `CREATE TABLE IF NOT EXISTS lead_replies (
  lead_id INTEGER PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
  replied_at INTEGER NOT NULL,
  handled_at INTEGER
)`;
const noReply = 'NOT EXISTS (SELECT 1 FROM lead_replies WHERE lead_id = leads.id)';
const createScheduledEmails = `CREATE TABLE IF NOT EXISTS scheduled_emails (
  lead_id INTEGER PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
  send_at INTEGER NOT NULL,
  consent_note TEXT NOT NULL,
  scheduled_at INTEGER NOT NULL
)`;
const createSendSettings = `CREATE TABLE IF NOT EXISTS scheduled_email_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1), paused INTEGER NOT NULL
)`;
const noOptOut = 'NOT EXISTS (SELECT 1 FROM lead_opt_outs WHERE email = leads.email)';
const insertContactableLead = `INSERT OR IGNORE INTO leads (business,email,subject,body)
  SELECT ?1, ?2, ?3, ?4 WHERE NOT EXISTS (SELECT 1 FROM lead_opt_outs WHERE email = ?2)`;
const createLeadFollowUps = `CREATE TABLE IF NOT EXISTS lead_followups (
  lead_id INTEGER PRIMARY KEY REFERENCES leads(id) ON DELETE CASCADE,
  follow_up_on TEXT,
  notes TEXT NOT NULL DEFAULT ''
)`;
const createFollowUpIndex = `CREATE INDEX IF NOT EXISTS lead_followups_due ON lead_followups (follow_up_on)`;
const followUpDate = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Karachi', year: 'numeric', month: '2-digit', day: '2-digit',
});
const followUpDisplay = new Intl.DateTimeFormat('en-PK', {
  timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric',
});

function localToday() {
  const parts = Object.fromEntries(followUpDate.formatToParts().map(part => [part.type, part.value]));
  return parts.year + '-' + parts.month + '-' + parts.day;
}

async function dueFollowUps(db, today) {
  const {results} = await db.prepare(`
    SELECT leads.business, leads.email, lead_followups.follow_up_on
    FROM lead_followups JOIN leads ON leads.id = lead_followups.lead_id
    WHERE follow_up_on <= ? AND NOT EXISTS (SELECT 1 FROM lead_opt_outs WHERE email = leads.email)
      AND NOT EXISTS (SELECT 1 FROM lead_replies WHERE lead_id = leads.id AND handled_at IS NULL)
    ORDER BY follow_up_on, leads.id LIMIT 7
  `).bind(today).all();
  if (!results.length) return '<p class="panel-copy">No follow-ups due. Set a date on a lead to add it here.</p>';
  return '<ul>' + results.slice(0, 6).map(lead => {
    const due = lead.follow_up_on === today ? 'Due today' : 'Overdue · ' + followUpDisplay.format(new Date(lead.follow_up_on));
    return '<li><a href="/?q=' + encodeURIComponent(lead.email) + '#queue">' + escapeHtml(lead.business) +
      '</a><span>' + escapeHtml(due) + '</span></li>';
  }).join('') + '</ul>' + (results.length > 6 ? '<p class="panel-copy"><a href="/?status=due#queue">View all due follow-ups</a></p>' : '');
}

async function receiveDeliveryEvent(request, env) {
  if (request.method !== 'POST') return new Response(null, {status: 405, headers: {Allow: 'POST'}});
  const secret = env.RESEND_WEBHOOK_SECRET?.trim();
  if (!env.DB || !secret?.startsWith('whsec_')) return new Response(null, {status: 503});

  const eventId = request.headers.get('svix-id') || '';
  const timestamp = request.headers.get('svix-timestamp') || '';
  const signatures = request.headers.get('svix-signature')?.trim().split(/\s+/) ?? [];
  if (!eventId || eventId.length > 150 || !/^\d{10}$/.test(timestamp) ||
      Math.abs(Date.now() / 1000 - Number(timestamp)) > 300 || !signatures.length) {
    return new Response(null, {status: 401});
  }

  const body = await request.text();
  if (body.length > 65536) return new Response(null, {status: 413});
  const decode = b64 => Uint8Array.from(atob(b64), char => char.charCodeAt(0));
  try {
    const key = await crypto.subtle.importKey('raw', decode(secret.slice(6)), {name: 'HMAC', hash: 'SHA-256'}, false, ['verify']);
    const signed = new TextEncoder().encode(eventId + '.' + timestamp + '.' + body);
    const checks = signatures.filter(sig => /^v1,[A-Za-z0-9+/]{43}=$/.test(sig));
    const verified = await Promise.all(checks.map(sig => crypto.subtle.verify('HMAC', key, decode(sig.slice(3)), signed)));
    if (!verified.some(Boolean)) return new Response(null, {status: 401});
  } catch {
    return new Response(null, {status: 401});
  }

  let event;
  try { event = JSON.parse(body); } catch { return new Response(null, {status: 400}); }
  if (!deliveryLabels.has(event?.type) && event?.type !== 'email.opened') return new Response(null, {status: 204});
  const messageId = event.data?.email_id;
  const occurredAt = Date.parse(event.created_at);
  if (typeof messageId !== 'string' || !messageId || messageId.length > 150 || !Number.isFinite(occurredAt)) {
    return new Response(null, {status: 400});
  }
  await env.DB.batch([
    env.DB.prepare(createDeliveryEvents),
    env.DB.prepare(`INSERT INTO delivery_events (event_id, message_id, event_type, occurred_at)
      VALUES (?, ?, ?, ?) ON CONFLICT(event_id) DO NOTHING`).bind(eventId, messageId, event.type, occurredAt),
  ]);
  return new Response(null, {status: 204});
}

const escapeHtml = value => String(value).replace(/[&<>"']/g, char =>
  ({'&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'}[char]));
const bookingUrl = 'https://calendar.app.google/UvNLeAtEVs6x4uFPA';

const initialActivityLimit = 5;
const maxActivityLimit = 100;
const activityTime = new Intl.DateTimeFormat('en-PK', {
  timeZone: 'Asia/Karachi', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit',
});

async function recentEmailOpens(db, limit = initialActivityLimit) {
  const {results} = await db.prepare(`
    SELECT leads.business, leads.email, MIN(delivery_events.occurred_at) AS opened_at
    FROM delivery_events
    JOIN lead_messages ON lead_messages.message_id = delivery_events.message_id
    JOIN leads ON leads.id = lead_messages.lead_id AND leads.status = 'sent'
    WHERE delivery_events.event_type = 'email.opened'
    GROUP BY lead_messages.message_id, leads.business, leads.email
    ORDER BY opened_at DESC, lead_messages.message_id DESC LIMIT ?
  `).bind(limit + 1).all();
  const html = results.length
    ? '<ul>' + results.slice(0, limit).map(open => {
      const time = new Date(open.opened_at);
      return '<li><div><a href="/?q=' + encodeURIComponent(open.email) + '#queue">' +
        escapeHtml(open.business) + '</a><span class="activity-label">Email open recorded</span></div>' +
        '<time datetime="' + time.toISOString() + '">' + escapeHtml(activityTime.format(time)) + '</time></li>';
    }).join('') + '</ul>'
    : '<p class="panel-copy">No email opens recorded yet.</p>';
  return {html, hasMore: results.length > limit && limit < maxActivityLimit};
}

async function sendEmail(apiKey, {to, subject, text}, idempotencyKey) {
const controller = new AbortController();
const timeout = setTimeout(() => controller.abort(), 15000);
try {
  const upstream = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + apiKey,
      'Content-Type': 'application/json',
      ...(idempotencyKey ? {'Idempotency-Key': idempotencyKey} : {}),
    },
    body: JSON.stringify({
      from: 'Modevo Sales <info@modevodesign.com>',
      to: [to], subject, text,
      ...(idempotencyKey ? {
        html: '<div>' + escapeHtml(text)
          .replaceAll(bookingUrl, '<a href="' + bookingUrl + '">' + bookingUrl + '</a>')
          .replace(/\r?\n/g, '<br>') + '</div>',
      } : {}),
    }),
    redirect: 'manual',
    signal: controller.signal,
  });
  if (upstream.status >= 300 && upstream.status < 400) return 'redirect';
  if (!upstream.ok) return String(upstream.status);
  const data = await upstream.json().catch(error => {
    if (error instanceof SyntaxError) return null;
    throw error;
  });
  return typeof data?.id === 'string' && data.id ? {messageId: data.id} : 'unexpected';
} catch {
  return controller.signal.aborted ? 'timeout' : 'connection';
} finally {
  clearTimeout(timeout);
}
}

async function completeLeadSend(db, apiKey, lead, scheduled = false) {
  const outcome = await sendEmail(apiKey, {
    to: lead.email, subject: lead.subject, text: lead.body,
  }, 'modevo-lead-' + lead.id);
  const statements = [];
  if (scheduled) statements.push(db.prepare('DELETE FROM scheduled_emails WHERE lead_id = ?').bind(lead.id));
  let result = 'unconfirmed';
  if (outcome?.messageId) {
    statements.push(
      db.prepare(`INSERT INTO lead_messages (lead_id, message_id, accepted_at) VALUES (?, ?, ?)
        ON CONFLICT(lead_id) DO UPDATE SET message_id=excluded.message_id, accepted_at=excluded.accepted_at`)
        .bind(lead.id, outcome.messageId, Date.now()),
      db.prepare("UPDATE leads SET status='sent' WHERE id=? AND status='sending'").bind(lead.id),
    );
    result = 'ok';
  } else if (/^4[0-9]{2}$/.test(outcome) && outcome !== '408' && outcome !== '409') {
    statements.push(db.prepare("UPDATE leads SET status='approved' WHERE id=? AND status='sending'").bind(lead.id));
    result = outcome;
  }
  if (statements.length) await db.batch(statements);
  return result;
}

async function processScheduledEmail(env, scheduledTime) {
  const apiKey = env.RESEND_API_KEY?.trim();
  if (!env.DB || !apiKey) return;
  await env.DB.batch([
    env.DB.prepare(createLeads), env.DB.prepare(createLeadMessages), env.DB.prepare(createOptOuts),
    env.DB.prepare(createScheduledEmails), env.DB.prepare(createSendSettings), env.DB.prepare(createLeadReplies),
  ]);
  const lead = await env.DB.prepare(`
    UPDATE leads SET status = 'sending'
    WHERE id = (
      SELECT leads.id FROM scheduled_emails JOIN leads ON leads.id = scheduled_emails.lead_id
      WHERE leads.status = 'queued' AND send_at <= ? AND ${noOptOut} AND ${noReply}
        AND COALESCE((SELECT paused FROM scheduled_email_settings WHERE id = 1), 1) = 0
      ORDER BY send_at, leads.id LIMIT 1
    )
    RETURNING id, email, subject, body
  `).bind(scheduledTime).first();
  if (lead) {
    const result = await completeLeadSend(env.DB, apiKey, lead, true);
    if (result !== 'ok') console.error('Scheduled email send result', lead.id, result);
  }
}

export default {
async scheduled(controller, env) {
  await processScheduledEmail(env, controller.scheduledTime);
},
async fetch(request, env) {
if (new URL(request.url).pathname === '/webhooks/resend') return receiveDeliveryEvent(request, env);
const headers={'content-type':'text/html; charset=utf-8','cache-control':'no-store','x-content-type-options':'nosniff','x-frame-options':'DENY'};
if(!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length<16) return new Response('Setup required: configure ADMIN_PASSWORD secret (16+ characters).',{status:503});
const auth=request.headers.get('Authorization')||''; let valid=false; try {valid=atob(auth.slice(6))==='admin:'+env.ADMIN_PASSWORD && auth.startsWith('Basic ')}catch{}
if(!valid)return new Response('Login required',{status:401,headers:{'WWW-Authenticate':'Basic realm="Modevo Sales"','Cache-Control':'no-store'}});
if(!env.DB)return new Response('Setup required: bind D1 database as DB',{status:503});
await env.DB.batch([
  env.DB.prepare(createLeads),
  env.DB.prepare(createLeadMessages),
  env.DB.prepare(createLeadFollowUps),
  env.DB.prepare(createOptOuts),
  env.DB.prepare(createScheduledEmails),
  env.DB.prepare(createLeadReplies),
  env.DB.prepare(createSendSettings),
  env.DB.prepare(createFollowUpIndex),
  env.DB.prepare(createDeliveryEvents),
  env.DB.prepare(createDeliveryIndex),
]);
const esc = escapeHtml;
const statuses = new Map([
  ['pending', 'Needs review'], ['approved', 'Approved'], ['rejected', 'Rejected'],
  ['queued', 'Scheduled'], ['sent', 'Accepted by Resend'], ['sending', 'Send in progress or unconfirmed'],
  ['opted_out', 'Do not contact'],
]);
function renderLead(lead) {
  const status = lead.opted_out ? 'opted_out' : lead.status;
  const label = (lead.opted_out ? null : deliveryLabels.get(lead.delivery_event)) || statuses.get(status) || status;
  const reviewButtons = status === 'pending'
    ? '<button name="action" value="approved">Approve draft</button><button class="secondary" name="action" value="rejected">Reject</button>'
    : status === 'rejected' ? '<button class="secondary" name="action" value="restore_review">Restore to Needs review</button>' : '';
  const review = reviewButtons ? '<form class="actions" method="post"><input type="hidden" name="id" value="' +
    esc(lead.id) + '">' + reviewButtons + '</form>' : '';
  const send = status === 'approved' && !lead.replied_at ? '<form class="actions" method="post"><input type="hidden" name="id" value="' + esc(lead.id) + '"><button name="action" value="send_lead">Send email</button></form>' : '';
  const editable = status === 'pending' || status === 'approved';
  const id = esc(lead.id);
  const scheduling = status === 'approved' && !lead.replied_at ? `<details><summary>Schedule email</summary><form method="post">
    <input type="hidden" name="id" value="${id}">
    <div class="field"><label for="send-at-${id}">Send date and time (Pakistan time)</label>
      <input id="send-at-${id}" type="datetime-local" name="send_at" required></div>
    <div class="field"><label for="consent-${id}">How did this contact opt in?</label>
      <input id="consent-${id}" name="consent_note" maxlength="500" required placeholder="For example, checked the email consent box on our inquiry form"></div>
    <p class="meta">Save draft changes first. Only schedule email for contacts who agreed to receive it.</p>
    <button name="action" value="schedule_email">Schedule email</button></form></details>`
    : status === 'queued' ? `<p class="meta">Scheduled for ${esc(activityTime.format(lead.send_at))} (Pakistan time)</p>
    <form method="post"><input type="hidden" name="id" value="${id}">
    <button class="secondary" name="action" value="cancel_scheduled_email">Cancel scheduled send</button></form>` : '';
  const draft = editable
    ? '<details><summary>Review or edit email draft</summary><form method="post">' +
      '<input type="hidden" name="id" value="' + id + '">' +
      '<div class="field"><label for="draft-subject-' + id + '">Subject</label><input id="draft-subject-' + id + '" name="subject" maxlength="10000" required value="' + esc(lead.subject) + '"></div>' +
      '<div class="field"><label for="draft-body-' + id + '">Message</label><textarea id="draft-body-' + id + '" name="body" rows="8" maxlength="10000" required>\n' + esc(lead.body) + '</textarea></div>' +
      '<p class="meta">Save your changes before sending.</p><div class="actions"><button class="secondary" name="action" value="edit_draft">Save draft</button>' +
      '<button type="button" class="secondary" data-insert-booking hidden>Add booking link</button></div></form></details>'
    : '<details><summary>Read email draft</summary><div class="draft">' + esc(lead.body) + '</div></details>';
  const due = lead.follow_up_on ? followUpDisplay.format(new Date(lead.follow_up_on)) : '';
  const followUp = '<details class="lead-followup"><summary>Follow-up &amp; notes<span class="followup-date">' +
    (due ? ' · ' + esc(due) : '') + '</span></summary><form method="post">' +
    '<input type="hidden" name="id" value="' + id + '">' +
    '<div class="field"><label for="followup-' + id + '">Follow-up date</label><input type="date" id="followup-' +
    id + '" name="follow_up_on" value="' + esc(lead.follow_up_on || '') + '"></div>' +
    '<div class="field"><label for="notes-' + id + '">Private notes</label><textarea id="notes-' + id +
    '" name="notes" rows="3" maxlength="4000">\n' + esc(lead.notes || '') + '</textarea></div>' +
    '<p class="meta">These notes stay in Modevo Sales. Clear the date to remove the reminder.</p>' +
    '<button class="secondary" name="action" value="save_followup">Save follow-up</button></form></details>';
  const replyControls = lead.replied_at || ['approved', 'queued', 'sending', 'sent'].includes(status)
    ? `<form class="actions" method="post"><input type="hidden" name="id" value="${id}">
      ${lead.replied_at
        ? '<span class="badge">' + (lead.handled_at ? 'Reply handled' : 'Reply needs attention') + ' · ' +
          esc(activityTime.format(lead.replied_at)) + '</span>' +
          (lead.handled_at ? '' : '<button class="secondary" name="action" value="handle_reply">Mark reply handled</button>') +
          '<button class="secondary" name="action" value="undo_reply">Undo reply status</button>'
        : '<button class="secondary" name="action" value="mark_replied">Mark as replied</button>'}
      </form>` : '';
  const contactPreference = lead.opted_out ? '' :
    '<details class="lead-followup"><summary>Contact preference</summary>' +
    '<p class="meta">Mark this address as opted out to block future emails and imports.</p>' +
    '<form method="post"><input type="hidden" name="id" value="' + id + '">' +
    '<button class="secondary" name="action" value="opt_out">Mark do not contact</button></form></details>';
  return '<article class="lead" data-lead-id="' + id + '"><div class="lead-header"><div><h3>' + esc(lead.business) + '</h3><p class="recipient">' + esc(lead.email) + '</p></div><span class="badge" data-status="' + esc(status) + '">' + esc(label) + '</span></div><p class="subject">' + esc(lead.subject) + '</p>' + draft + followUp + review + send + scheduling + replyControls + contactPreference + '</article>';
}
if (request.method === 'GET' && new URL(request.url).pathname === '/activity/opens') {
  const requested = Number(new URL(request.url).searchParams.get('limit'));
  const limit = Number.isSafeInteger(requested) ? Math.min(maxActivityLimit, Math.max(initialActivityLimit, requested)) : initialActivityLimit;
  return Response.json(await recentEmailOpens(env.DB, limit), {headers: {'Cache-Control': 'no-store'}});
}
if(request.method==='POST'){
if(request.headers.get('Origin')!==new URL(request.url).origin)return new Response('Forbidden',{status:403});
const f=await request.formData(); const action=f.get('action');
if (['mark_replied', 'handle_reply', 'undo_reply'].includes(action)) {
  const id = Number(f.get('id'));
  if (!Number.isSafeInteger(id) || id < 1) return new Response('Invalid lead', {status: 400, headers});
  if (action === 'mark_replied') {
    await env.DB.batch([
      env.DB.prepare(`INSERT OR IGNORE INTO lead_replies (lead_id, replied_at)
        SELECT id, ? FROM leads WHERE id = ? AND status IN ('approved', 'queued', 'sending', 'sent')`).bind(Date.now(), id),
      env.DB.prepare(`DELETE FROM scheduled_emails WHERE lead_id = ?
        AND EXISTS (SELECT 1 FROM leads WHERE id = ? AND status = 'queued')
        AND EXISTS (SELECT 1 FROM lead_replies WHERE lead_id = ?)`).bind(id, id, id),
      env.DB.prepare(`UPDATE leads SET status = 'approved' WHERE id = ? AND status = 'queued'
        AND EXISTS (SELECT 1 FROM lead_replies WHERE lead_id = ?)`).bind(id, id),
    ]);
  } else if (action === 'handle_reply') {
    await env.DB.prepare('UPDATE lead_replies SET handled_at = ? WHERE lead_id = ? AND handled_at IS NULL')
      .bind(Date.now(), id).run();
  } else {
    await env.DB.prepare('DELETE FROM lead_replies WHERE lead_id = ?').bind(id).run();
  }
  const next = new URL(request.url);
  next.hash = 'queue';
  return Response.redirect(next, 303);
}
if(action==='smtp_test'){
  const apiKey = env.RESEND_API_KEY?.trim();
  const result = apiKey ? await sendEmail(apiKey, {
    to: 'info@modevodesign.com',
    subject: 'Modevo email API test',
    text: 'Resend is working.',
  }) : 'missing-key';
  return Response.redirect(new URL('/?smtp=' + (result?.messageId ? 'ok' : result), request.url), 303);
}
if(action==='save_followup'){
  const id = Number(f.get('id'));
  const date = f.get('follow_up_on');
  const notes = f.get('notes');
  const parsedDate = typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date) ? new Date(date) : null;
  const validDate = date === '' || (parsedDate && Number.isFinite(parsedDate.valueOf()) && parsedDate.toISOString().slice(0, 10) === date);
  const inline = request.headers.get('X-Modevo-Followup') === '1';
  if (!Number.isSafeInteger(id) || id < 1 || !validDate || typeof notes !== 'string' || notes.length > 4000) {
    const error = 'Use a valid follow-up date and notes of up to 4,000 characters.';
    return inline ? Response.json({error}, {status: 400, headers: {'Cache-Control': 'no-store'}})
      : new Response(error, {status: 400, headers});
  }
  const saved = await env.DB.prepare(`INSERT INTO lead_followups (lead_id, follow_up_on, notes)
    SELECT id, ?, ? FROM leads WHERE id = ?
    ON CONFLICT(lead_id) DO UPDATE SET follow_up_on=excluded.follow_up_on, notes=excluded.notes`)
    .bind(date || null, notes.trim(), id).run();
  if (!saved.meta.changes) {
    const error = 'This lead is no longer available.';
    return inline ? Response.json({error}, {status: 404, headers: {'Cache-Control': 'no-store'}})
      : new Response(error, {status: 404, headers});
  }
  if (inline) {
    const today = localToday();
    return Response.json({dateLabel: parsedDate ? followUpDisplay.format(parsedDate) : '',
      isDue: Boolean(date && date <= today), dueHtml: await dueFollowUps(env.DB, today)}, {headers: {'Cache-Control': 'no-store'}});
  }
  const redirect = new URL(request.url);
  redirect.searchParams.set('followup', 'saved');
  redirect.hash = 'queue';
  return Response.redirect(redirect, 303);
}
if(action==='edit_draft'){
  const id = Number(f.get('id'));
  const subject = f.get('subject');
  const body = f.get('body');
  if (!Number.isSafeInteger(id) || id < 1 ||
      typeof subject !== 'string' || !subject.trim() || subject.length > 10000 ||
      typeof body !== 'string' || !body.trim() || body.length > 10000) {
    return new Response('Enter a subject and message of up to 10,000 characters each.', {status: 400, headers});
  }
  const saved = await env.DB.prepare(
    "UPDATE leads SET subject=?, body=? WHERE id=? AND status IN ('pending', 'approved')"
  ).bind(subject.trim(), body.trim(), id).run();
  const current = new URL(request.url);
  const next = new URL('/', request.url);
  for (const filter of ['q', 'status', 'page']) {
    if (current.searchParams.has(filter)) next.searchParams.set(filter, current.searchParams.get(filter));
  }
  next.searchParams.set('draft', saved.meta.changes ? 'saved' : 'unavailable');
  next.hash = 'queue';
  return Response.redirect(next, 303);
}
if (['schedule_email', 'cancel_scheduled_email', 'pause_scheduled_email', 'resume_scheduled_email'].includes(action)) {
  const next = new URL('/', request.url);
  next.hash = 'scheduled-email';
  if (action === 'pause_scheduled_email' || action === 'resume_scheduled_email') {
    await env.DB.prepare(`INSERT INTO scheduled_email_settings (id, paused) VALUES (1, ?)
      ON CONFLICT(id) DO UPDATE SET paused = excluded.paused`)
      .bind(Number(action === 'pause_scheduled_email')).run();
    return Response.redirect(next, 303);
  }

  const id = Number(f.get('id'));
  if (!Number.isSafeInteger(id) || id < 1) return new Response('Invalid lead', {status: 400, headers});
  if (action === 'schedule_email') {
    const date = f.get('send_at');
    const note = f.get('consent_note');
    const sendAt = typeof date === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(date)
      ? Date.parse(date + '+05:00') : NaN;
    if (!Number.isFinite(sendAt) || sendAt <= Date.now() ||
        new Date(sendAt + 5 * 3600000).toISOString().slice(0, 16) !== date ||
        typeof note !== 'string' || !note.trim() || note.length > 500) {
      return new Response('Enter a future date and time in Pakistan time and a valid opt-in note.', {status: 400, headers});
    }
    const [saved] = await env.DB.batch([
      env.DB.prepare(`INSERT INTO scheduled_emails (lead_id, send_at, consent_note, scheduled_at)
        SELECT id, ?, ?, ? FROM leads WHERE id = ? AND status = 'approved' AND ${noOptOut} AND ${noReply}`)
        .bind(sendAt, note.trim(), Date.now(), id),
      env.DB.prepare(`UPDATE leads SET status = 'queued' WHERE id = ? AND status = 'approved'
        AND EXISTS (SELECT 1 FROM scheduled_emails WHERE lead_id = leads.id)`).bind(id),
    ]);
    next.searchParams.set('scheduled', saved.meta.changes ? 'saved' : 'unavailable');
  } else {
    const [cancelled] = await env.DB.batch([
      env.DB.prepare("UPDATE leads SET status = 'approved' WHERE id = ? AND status = 'queued'").bind(id),
      env.DB.prepare(`DELETE FROM scheduled_emails WHERE lead_id = ?
        AND EXISTS (SELECT 1 FROM leads WHERE id = ? AND status = 'approved')`).bind(id, id),
    ]);
    next.searchParams.set('scheduled', cancelled.meta.changes ? 'cancelled' : 'unavailable');
  }
  return Response.redirect(next, 303);
}
if(action==='opt_out'){
  const id = Number(f.get('id'));
  if (!Number.isSafeInteger(id) || id < 1) return new Response('Invalid lead', {status: 400, headers});
  const lead = await env.DB.prepare('SELECT email FROM leads WHERE id=?').bind(id).first();
  if (!lead) return new Response('Lead unavailable', {status: 404, headers});
  await env.DB.batch([
    env.DB.prepare('INSERT OR IGNORE INTO lead_opt_outs (email, opted_out_at) VALUES (?, ?)')
      .bind(lead.email.trim().toLowerCase(), Date.now()),
    env.DB.prepare("DELETE FROM scheduled_emails WHERE lead_id IN (SELECT id FROM leads WHERE email = ? COLLATE NOCASE AND status = 'queued')")
      .bind(lead.email),
    env.DB.prepare("UPDATE leads SET status = 'approved' WHERE email = ? COLLATE NOCASE AND status = 'queued'").bind(lead.email),
  ]);
  const next = new URL(request.url);
  next.searchParams.set('contact', 'opted-out');
  next.hash = 'queue';
  return Response.redirect(next, 303);
}
if(action==='send_lead'){
  const result = code => {
    const next = new URL(request.url);
    next.searchParams.set('send', code);
    next.hash = 'queue';
    return Response.redirect(next, 303);
  };
  const id = Number(f.get('id'));
  if (!Number.isSafeInteger(id) || id < 1) return new Response('Invalid lead', {status: 400});
  const apiKey = env.RESEND_API_KEY?.trim();
  if (!apiKey) return result('missing-key');
  const lead = await env.DB.prepare(
    `UPDATE leads SET status='sending' WHERE id=? AND status='approved'
      AND ${noOptOut} AND ${noReply}
      RETURNING id, email, subject, body`
  ).bind(id).first();
  if (!lead) {
    const blocked = await env.DB.prepare('SELECT 1 FROM leads JOIN lead_opt_outs ON lead_opt_outs.email = leads.email WHERE leads.id=?')
      .bind(id).first();
    return result(blocked ? 'opted-out' : 'unavailable');
  }

  return result(await completeLeadSend(env.DB, apiKey, lead));
}
if(action==='bulk_import'){
let rows;try{rows=JSON.parse(String(f.get('leads')||''))}catch{return new Response('Invalid JSON',{status:400})}
if(!Array.isArray(rows)||rows.length>100||!rows.length)return new Response('Expected 1–100 leads',{status:400});
const values=rows.map(r=>['business','email','subject','body'].map(k=>typeof r?.[k]==='string'?r[k].trim():''));
for(const v of values){v[1]=v[1].toLowerCase();if(v.some(x=>!x||x.length>10000)||!/^\S+@\S+\.\S+$/.test(v[1]))return new Response('Invalid lead in batch',{status:400});}
const results=await env.DB.batch(values.map(v=>env.DB.prepare(insertContactableLead).bind(...v)));
const count=results.reduce((n,r)=>n+(r.meta?.changes||0),0);
return Response.redirect(new URL('/?status=pending&imported='+count+'&skipped='+(values.length-count)+'#queue',request.url),303);
}
if(action==='add'){
  const vals = ['business','email','subject','body'].map(key => String(f.get(key) || '').trim());
  vals[1] = vals[1].toLowerCase();
  if (vals.some(v => !v || v.length > 10000) || !/^\S+@\S+\.\S+$/.test(vals[1])) return new Response('Invalid lead', {status: 400});
  const inserted = await env.DB.prepare(insertContactableLead).bind(...vals).run();
  const next = new URL('/', request.url);
  if (!inserted.meta.changes) next.searchParams.set('contact', 'not-added');
  return Response.redirect(next, 303);
}
else if (action === 'approved' || action === 'rejected' || action === 'restore_review') {
  const id = Number(f.get('id'));
  const restoring = action === 'restore_review';
  const fromStatus = restoring ? 'rejected' : 'pending';
  const toStatus = restoring ? 'pending' : action;
  if (!Number.isSafeInteger(id) || id < 1) return new Response('Invalid lead', {status: 400, headers});
  const lead = await env.DB.prepare(`UPDATE leads SET status=? WHERE id=? AND status=?
    AND NOT EXISTS (SELECT 1 FROM lead_opt_outs WHERE email = leads.email)
    RETURNING *, (SELECT follow_up_on FROM lead_followups WHERE lead_id=leads.id) AS follow_up_on,
    (SELECT notes FROM lead_followups WHERE lead_id=leads.id) AS notes,
    (SELECT replied_at FROM lead_replies WHERE lead_id=leads.id) AS replied_at,
    (SELECT handled_at FROM lead_replies WHERE lead_id=leads.id) AS handled_at`)
    .bind(toStatus, id, fromStatus).first();
  if (request.headers.get('X-Modevo-Review') === '1') {
    return Response.json(lead ? {card: renderLead(lead), status: lead.status} : {error: 'This lead’s status has changed or it is marked Do not contact.'},
      {status: lead ? 200 : 409, headers: {'Cache-Control': 'no-store'}});
  }
  const redirect = new URL(request.url);
  redirect.hash = 'queue';
  return Response.redirect(redirect, 303);
}
return Response.redirect(new URL('/',request.url),303);
}
const params = new URL(request.url).searchParams;
const search = (params.get('q') || '').trim().slice(0, 120);

const today = localToday();
const requestedStatus = params.get('status');
const status = ['due', 'replies'].includes(requestedStatus) || statuses.has(requestedStatus) ? requestedStatus : '';
const queuePageSize = 25;
const where = `WHERE (? = '' OR (? = 'opted_out' AND lead_opt_outs.email IS NOT NULL)
  OR (? = 'replies' AND replied_at IS NOT NULL AND handled_at IS NULL)
  OR (lead_opt_outs.email IS NULL AND (leads.status = ? OR (? = 'due' AND follow_up_on <= ?
    AND (replied_at IS NULL OR handled_at IS NOT NULL)))))
  AND (? = '' OR instr(lower(business || ' ' || leads.email || ' ' || subject), lower(?)) > 0)`;
const matching = [status, status, status, status, status, today, search, search];
const joinFollowUps = `FROM leads LEFT JOIN lead_followups ON lead_followups.lead_id = leads.id
  LEFT JOIN lead_opt_outs ON lead_opt_outs.email = leads.email
  LEFT JOIN lead_replies ON lead_replies.lead_id = leads.id`;
const {total} = await env.DB.prepare('SELECT COUNT(*) AS total ' + joinFollowUps + ' ' + where).bind(...matching).first();
const pages = Math.max(1, Math.ceil(total / queuePageSize));
const requestedPage = Number(params.get('page'));
const queuePage = Number.isSafeInteger(requestedPage) ? Math.max(1, Math.min(requestedPage, pages)) : 1;
const offset = (queuePage - 1) * queuePageSize;
const {results} = await env.DB.prepare(
  `SELECT leads.*, lead_replies.replied_at, lead_replies.handled_at, scheduled_emails.send_at, lead_messages.message_id, lead_followups.follow_up_on, lead_followups.notes, lead_opt_outs.email IS NOT NULL AS opted_out,
    (SELECT event_type FROM delivery_events WHERE message_id = lead_messages.message_id
      AND event_type <> 'email.opened'
      ORDER BY occurred_at DESC, event_id DESC LIMIT 1) AS delivery_event
  ${joinFollowUps}
  LEFT JOIN scheduled_emails ON leads.id = scheduled_emails.lead_id
  LEFT JOIN lead_messages ON leads.id = lead_messages.lead_id AND leads.status = 'sent'
  ${where}
  ORDER BY CASE WHEN ? = 'due' THEN follow_up_on END, leads.id DESC LIMIT ? OFFSET ?`
).bind(...matching, status, queuePageSize, offset).all();
const smtpResult = params.get('smtp') || '';
const smtpMessages = new Map([
  ['ok', 'Resend accepted the test email. Check the Roundcube inbox to confirm delivery.'],
  ['missing-key', 'Cloudflare is missing the RESEND_API_KEY secret.'],
  ['401', 'Resend returned HTTP 401. Check the RESEND_API_KEY secret in Cloudflare.'],
  ['403', 'Resend returned HTTP 403. Check the API key permissions and verified sending domain.'],
  ['429', 'Resend rate limited the request. Try again shortly.'],
  ['timeout', 'Resend did not respond within 15 seconds. Check the Resend dashboard before retrying.'],
  ['connection', 'Cloudflare could not connect to Resend. Check the Resend service status.'],
  ['redirect', 'Resend returned a redirect. Check the API endpoint before retrying.'],
  ['unexpected', 'Resend returned an unexpected response. Check the Resend dashboard.'],
]);
const smtpMessage = smtpMessages.get(smtpResult) ??
  (/^[45][0-9]{2}$/.test(smtpResult) ? 'Resend returned HTTP ' + smtpResult + '. Check the Resend dashboard.' : '');

const bulkImport = '<section><h2>Bulk import leads</h2><p>Paste a JSON array containing business, email, subject and body. Duplicate email addresses are skipped.</p><form method="post"><textarea name="leads" rows="8" placeholder="Paste lead JSON here" required></textarea><button name="action" value="bulk_import">Import leads</button></form></secti';
const sendResult = params.get('send');
const sendMessages = new Map([
  ['ok', 'Resend accepted the lead email. Check Resend for delivery status.'],
  ['missing-key', 'Cloudflare is missing the RESEND_API_KEY secret.'],
  ['opted-out', 'This address is marked Do not contact. No email was sent.'],
  ['unavailable', 'This draft is no longer available to send. Check its current status.'],
  ['unconfirmed', 'Resend acceptance could not be confirmed. Check Resend for this recipient before attempting to send again.'],
]);
const sendMessage = sendMessages.get(sendResult) ??
  (/^4[0-9]{2}$/.test(sendResult ?? '') ? 'Resend declined the send (HTTP ' + sendResult + '). The draft is still approved.' : '');
const draftMessage = new Map([
  ['saved', 'Draft changes saved.'],
  ['unavailable', 'This draft can no longer be edited. Check its current status.'],
]).get(params.get('draft'));
const queue = results.map(renderLead).join('');
const filterLinks = [['', 'All leads'], ['due', 'Follow-ups due'], ['replies', 'Replies to handle'], ...statuses].map(([value, label]) => {
  const target = new URL('/', request.url);
  if (search) target.searchParams.set('q', search);
  if (value) target.searchParams.set('status', value);
  return '<a href="' + esc(target.pathname + target.search + '#queue') + '" data-filter="' + value + '"' +
    (status === value ? ' aria-current="true"' : '') + '>' + label + '</a>';
}).join('');
function queuePageUrl(page) {
  const target = new URL('/', request.url);
  if (search) target.searchParams.set('q', search);
  if (status) target.searchParams.set('status', status);
  if (page > 1) target.searchParams.set('page', page);
  return esc(target.pathname + target.search + '#queue');
}
const range = results.length ? 'Showing ' + (offset + 1) + '–' + (offset + results.length) + ' of ' + total + ' leads' : '0 leads';
const pagination = pages > 1 ? '<nav class="queue-pagination" aria-label="Lead queue pagination">' +
  (queuePage > 1 ? '<a data-queue-page href="' + queuePageUrl(queuePage - 1) + '">Previous</a>' : '') +
  '<span>Page ' + queuePage + ' of ' + pages + '</span>' +
  (queuePage < pages ? '<a data-queue-page href="' + queuePageUrl(queuePage + 1) + '">Next</a>' : '') + '</nav>' : '';
const queueResults = '<p id="visible-leads" class="meta">' + range + '</p><div class="lead-list">' + queue +
  '</div><p class="empty"' + (results.length ? ' hidden' : '') + '>' +
  (search || status ? 'No leads match these filters.' : 'Add a prospect or import leads to start reviewing drafts.') + '</p>' + pagination;
if (request.headers.get('X-Modevo-Queue') === '1') {
  return Response.json({results: queueResults, status, search, page: queuePage}, {headers: {'Cache-Control': 'no-store'}});
}
const [settings, scheduledCount, replyCount] = await Promise.all([
  env.DB.prepare('SELECT paused FROM scheduled_email_settings WHERE id = 1').first(),
  env.DB.prepare("SELECT COUNT(*) AS total FROM leads WHERE status = 'queued'").first(),
  env.DB.prepare("SELECT COUNT(*) AS total FROM lead_replies WHERE handled_at IS NULL").first(),
]);
const paused = settings?.paused !== 0;
const scheduleNotice = new Map([
  ['saved', 'Email scheduled.'],
  ['cancelled', 'Scheduled send cancelled. The draft is approved.'],
  ['unavailable', 'This draft is no longer available for that action. Check its current status.'],
]).get(params.get('scheduled'));
const [opens, followUps] = await Promise.all([recentEmailOpens(env.DB), dueFollowUps(env.DB, today)]);
return new Response(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Modevo Sales</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:wght@600..800&amp;family=DM+Sans:wght@400..750&amp;display=swap" rel="stylesheet">
<style>
:root {
  color-scheme: light;
  --ink: #142725;
  --sub: #52635e;
  --line: #d5e1da;
  --paper: #fffefa;
  --accent: #00614e;
  --focus: #057c67;
  --display: "Bricolage Grotesque", "DM Sans", system-ui, sans-serif;
  --body: "DM Sans", system-ui, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: #f0f4ef; color: var(--ink); font: 1rem/1.55 var(--body); }
[hidden] { display: none !important; }
a { color: var(--accent); text-underline-offset: .22em; }
:focus-visible { outline: 3px solid var(--focus); outline-offset: 3px; }
.wrap { width: min(1220px, calc(100% - 3rem)); margin-inline: auto; }
.site-header {
  color: #f4fff7;
  background: radial-gradient(ellipse at 78% 110%, #287960 0, transparent 50%),
              linear-gradient(112deg, #10312c, #155044 73%, #153d36);
  border-bottom: 1px solid #458271;
}
.top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .75rem 1.4rem; padding-block: 1rem; border-bottom: 1px solid #c2e5d533; }
.wordmark { color: #f4fff7; font-family: var(--display); font-size: 1.22rem; font-weight: 800; letter-spacing: -.04em; text-decoration: none; }
.workspace-nav { display: flex; flex-wrap: wrap; align-items: center; gap: .3rem; }
.workspace-nav a { color: #f4fff7; padding: .43rem .72rem; border-radius: .45rem; font-size: .9rem; font-weight: 680; text-decoration: none; }
.workspace-nav a:hover { background: #ffffff23; }
.workspace-nav a:focus-visible, .wordmark:focus-visible { outline-color: #f7dc93; }
.workspace-nav .nav-import { margin-left: .3rem; background: #f6df9a; color: #263928; }
.workspace-nav .nav-import:hover { background: #ffedb7; }
.hero { display: flex; align-items: end; justify-content: space-between; flex-wrap: wrap; gap: 1rem; padding-block: 1.7rem 1.9rem; }
h1, h2, h3, p { margin: 0; }
h1, h2, h3 { font-family: var(--display); letter-spacing: -.035em; line-height: 1.14; }
h1 { font-size: clamp(2.05rem, 5vw, 3.6rem); font-weight: 760; letter-spacing: -.065em; }
h2 { font-size: 1.45rem; font-weight: 740; }
h3 { font-size: 1.16rem; font-weight: 710; overflow-wrap: anywhere; }
main { display: grid; grid-template-columns: minmax(0, 1fr) minmax(17rem, 22rem); align-items: start; gap: 1.3rem; padding-block: 1.4rem 2.5rem; }
section { min-width: 0; border: 1px solid var(--line); border-radius: 1rem; padding: 1.25rem; background: var(--paper); }
section[id], #import { scroll-margin-top: 1rem; }
#queue { box-shadow: 0 .55rem 1.4rem #15352e0a; }
aside { display: grid; gap: .9rem; min-width: 0; }
aside h2, #import h2 { font-size: 1.22rem; }
#followups { background: #eaf2f9; border-color: #d0e1ef; }
#due-followups ul { list-style: none; margin: .65rem 0 0; padding: 0; }
#due-followups li { padding: .5rem .65rem; margin-top: .35rem; background: #f9fcff; border: 1px solid #d8e6f1; border-radius: .5rem; overflow-wrap: anywhere; }
#due-followups li a { font-weight: 720; }
#due-followups li span, .followup-date { color: var(--sub); font-size: .83rem; font-weight: 550; }
#due-followups li span { display: block; }
.lead-followup { margin-top: .6rem; }
#email-activity { background: #e4f3eb; border-color: #c7e1d4; }
#booking { background: #fff6df; border-color: #eaddbb; }
#booking a { display: inline-block; margin-top: .2rem; color: #62470b; font-weight: 750; }
#email { background: #f7faf7; }
.lead-list { display: grid; gap: .7rem; margin-top: .6rem; }
.lead { min-width: 0; background: #fff; border: 1px solid var(--line); border-radius: .75rem; padding: 1rem; }
.lead-header, .actions { display: flex; gap: .6rem .8rem; flex-wrap: wrap; align-items: start; }
.lead-header { justify-content: space-between; }
.lead-header > div { min-width: 0; }
.recipient, .meta, .panel-copy { color: var(--sub); overflow-wrap: anywhere; }
.recipient { margin-top: .18rem; font-size: .92rem; }
.subject { margin: .65rem 0 .45rem; font-weight: 720; overflow-wrap: anywhere; }
.badge { color: #43564d; background: #edf2ec; border-radius: 99rem; padding: .19rem .62rem; font-size: .8rem; font-weight: 750; }
.badge[data-status=pending] { color: #654806; background: #fff0c7; }
.badge[data-status=approved] { color: #125843; background: #d7f3e5; }
.badge[data-status=sent] { color: #214d70; background: #e1eff8; }
.badge[data-status=rejected], .badge[data-status=opted_out] { color: #7b3147; background: #fde5ec; }
details { border-top: 1px solid var(--line); padding-top: .65rem; }
summary { cursor: pointer; color: var(--accent); font-weight: 710; }
.draft { white-space: pre-wrap; overflow-wrap: anywhere; margin-top: .65rem; }
form { margin-top: .75rem; }
label { display: block; font-size: .88rem; font-weight: 730; margin-bottom: .25rem; }
input:not([type=hidden]), select, textarea {
  display: block; width: 100%; border: 1px solid #9eb2a8; border-radius: .55rem;
  padding: .55rem .65rem; font: inherit; color: inherit; background: white;
}
textarea { resize: vertical; }
#import textarea { font-family: ui-monospace, monospace; font-size: .91rem; }
.field + .field { margin-top: .65rem; }
button { border: 1px solid var(--accent); border-radius: .53rem; padding: .47rem .84rem; min-height: 2.65rem; font: inherit; font-weight: 730; cursor: pointer; background: var(--accent); color: white; }
button:hover { background: #004d3e; }
button.secondary { background: #fff; color: var(--accent); }
button.secondary:hover { background: #e8f4ed; }
button[value=send_lead] { background: #153f34; border-color: #153f34; }
button[value=send_lead]:hover { background: #0c3027; }
aside button, details button { margin-top: .55rem; }
.filters { display: flex; flex-wrap: wrap; gap: .65rem; align-items: end; margin-top: .6rem; }
.filters .search { flex: 1 1 11rem; }
.status-filters { display: flex; flex-wrap: wrap; gap: .35rem; margin-top: .85rem; }
.status-filters a { background: #f0f5ef; color: #294d41; border: 1px solid #d9e5db; border-radius: .5rem; padding: .43rem .66rem; font-size: .85rem; font-weight: 700; text-decoration: none; }
.status-filters a:hover { background: #deeee4; }
.status-filters a[aria-current=true] { background: var(--accent); color: white; border-color: var(--accent); }
#queue-results[aria-busy=true] { opacity: .72; }
button:disabled { opacity: .65; cursor: wait; }
.meta, .panel-copy { margin-top: .45rem; }
#visible-leads { margin-top: .8rem; font-size: .9rem; }
.queue-pagination { display: flex; flex-wrap: wrap; align-items: center; justify-content: center; gap: .6rem; margin-top: 1rem; }
.queue-pagination span { color: var(--sub); font-size: .88rem; }
.queue-pagination a { border: 1px solid var(--line); background: #f4f8f4; border-radius: .55rem; padding: .4rem .75rem; font-size: .9rem; font-weight: 720; text-decoration: none; }
.queue-pagination a:hover { background: #e4f2e8; }
.notice { margin-top: .65rem; border-left: 3px solid var(--accent); border-radius: .35rem; padding: .5rem .68rem; background: #e4f3e9; }
.empty { padding: 1rem 0; color: var(--sub); }
#open-notices ul { list-style: none; margin: .65rem 0 0; padding: 0; }
#open-notices li {
  display: flex; justify-content: space-between; align-items: baseline; gap: .4rem .8rem; flex-wrap: wrap;
  margin-top: .42rem; padding: .55rem .65rem; background: #f8fdf9; border: 1px solid #dcece3;
  border-radius: .5rem; overflow-wrap: anywhere; font-size: .9rem;
}
#open-notices li > div { min-width: 0; }
#open-notices li a { font-weight: 750; text-decoration: none; }
#open-notices li a:hover { text-decoration: underline; }
#open-notices time, .activity-label { color: var(--sub); font-size: .78rem; }
.activity-label { display: block; }
.activity-actions, .booking-actions { display: flex; flex-wrap: wrap; align-items: baseline; gap: .25rem .8rem; }
.activity-actions button, .booking-actions button { font-size: .86rem; min-height: 2.3rem; }
.booking-actions { margin-top: .6rem; }
.booking-actions a { text-decoration: underline; }
@media (max-width: 800px) {
  main { grid-template-columns: 1fr; }
  .top { align-items: start; }
  .wrap { width: calc(100% - 1.6rem); }
}
@media (max-width: 450px) {
  .hero { align-items: start; padding-block: 1.25rem; }
  section, .lead { padding: .85rem; }
  .workspace-nav a { padding-inline: .45rem; }
}
#today { grid-column: 1 / -1; }
.today-actions { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: .65rem; margin-top: .85rem; }
.today-actions a { display: block; padding: .75rem; border: 1px solid currentColor; border-radius: .65rem; }
</style>
</head>
<body>
<header class="site-header">
  <div class="wrap">
    <div class="top">
      <a class="wordmark" href="/">Modevo Design</a>
      <nav class="workspace-nav" aria-label="Workspace">
        <a href="#queue">Lead queue</a><a href="#followups">Follow-ups</a><a href="#email-activity">Email activity</a><a href="#booking">Discovery calls</a><a href="#add">Add prospect</a><a href="#import" class="nav-import">JSON import</a>
      </nav>
    </div>
    <div class="hero"><h1>Sales workspace</h1></div>
  </div>
</header>
<main class="wrap">
<section id="today" aria-labelledby="today-title">
  <h2 id="today-title">Today’s Work</h2>
  <nav class="today-actions" aria-label="Today’s work">
    <a href="/?status=pending#queue">Review new leads</a>
    <a href="/?status=replies#queue">Replies to handle · ${replyCount.total}</a>
    <a href="/?status=due#queue">Due follow-ups</a>
    <a href="/?status=queued#queue">Scheduled emails · ${scheduledCount.total}</a>
    <a href="#booking">Discovery calls</a>
    <a href="#email-activity">Email activity</a>
  </nav>
</section>
<section id="queue" aria-labelledby="queue-title">
  <h2 id="queue-title">Lead queue</h2>
  ${params.has('imported') ? '<p class="notice" role="status">Imported: ' + esc(params.get('imported')) + ' · Skipped: ' + esc(params.get('skipped')) + '</p>' : ''}
  ${env.RESEND_WEBHOOK_SECRET ? '' : '<p class="meta">Connect the Resend webhook to see delivery updates here.</p>'}
  ${sendMessage || draftMessage ? '<p class="notice" role="status">' + esc(sendMessage || draftMessage) + '</p>' : ''}
  ${params.get('followup') === 'saved' ? '<p class="notice" role="status">Follow-up saved.</p>' : ''}
  ${params.get('contact') === 'opted-out' ? '<p class="notice" role="status">Address marked Do not contact.</p>' : ''}
  ${params.get('contact') === 'not-added' ? '<p class="notice" role="status">Address was already in the queue or marked Do not contact.</p>' : ''}
  <nav class="status-filters" aria-label="Filter leads by status">${filterLinks}</nav>
  <form class="filters" id="lead-filter-form" method="get" action="/#queue" role="search">
    <input type="hidden" name="status" id="lead-filter-status" value="${status}">
    <div class="search"><label for="q">Search leads</label><input type="search" name="q" id="q" maxlength="120" value="${esc(search)}" placeholder="Business, email, or subject"></div>
    <button class="secondary">Search</button>
  </form>
  <p id="queue-feedback" class="notice" role="status" hidden></p>
  <div id="queue-results" tabindex="-1">${queueResults}</div>
</section>
<aside aria-label="Lead and email tools">
<section id="followups" aria-labelledby="followups-title">
  <h2 id="followups-title">Today’s follow-ups</h2>
  <p class="panel-copy">Due today or overdue · Pakistan time</p>
  <div id="due-followups" aria-live="polite">${followUps}</div>
</section>
<section id="email-activity" aria-labelledby="activity-title">
  <h2 id="activity-title">Email activity</h2>
  <p class="panel-copy">Recent opens · Pakistan time</p>
  <div id="open-notices" aria-live="polite">${opens.html}</div>
  <div class="activity-actions">
    <button type="button" class="secondary" id="show-more-opens" aria-controls="open-notices" hidden>Show more</button>
    <button type="button" class="secondary" id="show-fewer-opens" aria-controls="open-notices" hidden>Show less</button>
  </div>
  <p class="meta" id="activity-feedback" role="status" hidden></p>
</section>
<section id="booking" aria-labelledby="booking-title">
  <h2 id="booking-title">Discovery calls</h2>
  <p class="panel-copy">Share the booking page with clients. Confirmed meetings appear in your Google Calendar.</p>
  <div class="booking-actions">
    <a href="${bookingUrl}" id="client-booking-link" target="_blank" rel="noopener noreferrer">Preview client booking page</a>
    <a href="https://calendar.google.com/calendar/" target="_blank" rel="noopener noreferrer">View my calendar</a>
    <button type="button" class="secondary" id="copy-booking-link" hidden>Copy booking link</button>
  </div>
  <p class="meta" id="booking-feedback" role="status" hidden></p>
</section>
<section id="add">
  <h2>Add prospect</h2>
  <form method="post"><input type="hidden" name="action" value="add">
    <div class="field"><label for="business">Business name</label><input id="business" name="business" required></div>
    <div class="field"><label for="email-address">Public business email</label><input type="email" id="email-address" name="email" required></div>
    <div class="field"><label for="subject">Subject</label><input id="subject" name="subject" required></div>
    <div class="field"><label for="body">Email draft</label><textarea id="body" name="body" rows="5" required></textarea></div>
    <button>Add lead</button>
  </form>
</section>
<div id="import">${bulkImport}</div>
<section id="scheduled-email">
  <h2>Scheduled emails</h2>
  <p class="panel-copy">${paused ? 'Sending paused' : 'Sending active'} · ${scheduledCount.total} queued</p>
  ${scheduleNotice ? '<p class="notice" role="status">' + esc(scheduleNotice) + '</p>' : ''}
  <form class="actions" method="post" action="/">
    <a href="/?status=queued#queue">View scheduled emails</a>
    <button class="secondary" name="action" value="${paused ? 'resume_scheduled_email' : 'pause_scheduled_email'}">
      ${paused ? 'Resume sending' : 'Pause sending'}
    </button>
  </form>
</section>
<section id="email">
  <h2>Email delivery test</h2><p class="panel-copy">Send a test to info@modevodesign.com through Resend.</p>
  ${smtpMessage ? '<p class="notice" role="status">' + esc(smtpMessage) + '</p>' : ''}
  <form method="post"><button name="action" value="smtp_test">Send Test Email</button></form>
</section>
</aside>
</main>
<script>
  const filterForm = document.getElementById('lead-filter-form');
  const resultsPanel = document.getElementById('queue-results');
  const feedback = document.getElementById('queue-feedback');
  const statusLinks = [...document.querySelectorAll('[data-filter]')];
  let pendingFilter;
  function announce(message) {
    feedback.textContent = message;
    feedback.hidden = !message;
  }
  async function loadQueue(url, pushHistory, preserveEdits = false) {
    pendingFilter?.abort();
    const controller = new AbortController();
    pendingFilter = controller;
    resultsPanel.setAttribute('aria-busy', 'true');
    try {
      const response = await fetch(url, {headers: {'X-Modevo-Queue': '1'}, signal: controller.signal});
      if (!response.ok) throw Error();
      const data = await response.json();
      if (controller.signal.aborted) return;
      const updated = document.createElement('template');
      updated.innerHTML = data.results;
      if (preserveEdits) {
        const dirtyCards = new Map([...resultsPanel.querySelectorAll('[data-lead-id][data-dirty]')]
          .map(card => [card.dataset.leadId, card]));
        for (const card of updated.content.querySelectorAll('[data-lead-id]')) {
          const dirty = dirtyCards.get(card.dataset.leadId);
          if (dirty) card.replaceWith(dirty);
        }
      }
      resultsPanel.replaceChildren(updated.content);
      if (data.page > 1) url.searchParams.set('page', data.page);
      else url.searchParams.delete('page');
      filterForm.elements.q.value = data.search;
      filterForm.elements.status.value = data.status;
      for (const link of statusLinks) {
        const target = new URL('/', location.href);
        if (data.search) target.searchParams.set('q', data.search);
        if (link.dataset.filter) target.searchParams.set('status', link.dataset.filter);
        link.href = target.pathname + target.search + '#queue';
        if (link.dataset.filter === data.status) link.setAttribute('aria-current', 'true');
        else link.removeAttribute('aria-current');
      }
      if (pushHistory && url.pathname + url.search !== location.pathname + location.search) {
        history.pushState(null, '', url.pathname + url.search + '#queue');
      } else if (!pushHistory && url.pathname === location.pathname && url.search !== location.search) {
        history.replaceState(null, '', url.pathname + url.search + (location.hash || '#queue'));
      }
      announce('');
    } catch {
      if (!controller.signal.aborted) announce('Could not load this filter. Try again.');
    } finally {
      if (pendingFilter === controller) resultsPanel.removeAttribute('aria-busy');
    }
  }
  for (const link of statusLinks) {
    link.addEventListener('click', event => {
      if (event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
      event.preventDefault();
      loadQueue(new URL(link.href), true);
    });
  }
  filterForm.addEventListener('submit', event => {
    event.preventDefault();
    const url = new URL('/', location.href);
    for (const [key, value] of new FormData(filterForm)) if (value) url.searchParams.set(key, value);
    loadQueue(url, true);
  });
  addEventListener('popstate', () => loadQueue(new URL(location.href), false));
  resultsPanel.addEventListener('click', async event => {
    const link = event.target.closest('[data-queue-page]');
    if (!link || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    await loadQueue(new URL(link.href), true);
    resultsPanel.focus({preventScroll: true});
    document.getElementById('queue-title').scrollIntoView({block: 'start'});
  });
  resultsPanel.addEventListener('input', event => {
    const card = event.target.closest('[data-lead-id]');
    if (card) card.dataset.dirty = 'true';
  });
  resultsPanel.addEventListener('submit', async event => {
    const button = event.submitter;
    if (!button || !['approved', 'rejected', 'restore_review'].includes(button.value)) return;
    event.preventDefault();
    const form = event.target;
    if (form.dataset.saving) return;
    const card = form.closest('[data-lead-id]');
    const formData = new FormData(form);
    formData.set('action', button.value);
    form.dataset.saving = 'true';
    for (const control of form.querySelectorAll('button')) control.disabled = true;
    try {
      const response = await fetch(location.href, {method: 'POST', headers: {'X-Modevo-Review': '1'}, body: formData});
      const data = await response.json();
      if (!response.ok) throw Error(data.error || 'Could not update this lead. Try again.');
      const currentCard = [...resultsPanel.querySelectorAll('[data-lead-id]')]
        .find(item => item.dataset.leadId === card.dataset.leadId);
      const shouldRestoreFocus = currentCard === card && document.activeElement === document.body;
      const activeFilter = filterForm.elements.status.value;
      if (currentCard && (!activeFilter || activeFilter === data.status || activeFilter === 'due')) {
        currentCard.outerHTML = data.card;
      } else if (currentCard) {
        currentCard.remove();
        await loadQueue(new URL(location.href), false, true);
      }
      if (shouldRestoreFocus) resultsPanel.focus({preventScroll: true});
      announce({approved: 'Lead approved.', rejected: 'Lead rejected.', pending: 'Lead restored to Needs review.'}[data.status]);
    } catch (error) {
      announce(error instanceof SyntaxError ? 'Could not update this lead. Try again.' : error.message);
    } finally {
      delete form.dataset.saving;
      for (const control of form.querySelectorAll('button')) control.disabled = false;
    }
  });

  const dueFollowUpsPanel = document.getElementById('due-followups');
  let followUpSaving = false;
  resultsPanel.addEventListener('submit', async event => {
    const button = event.submitter;
    if (button?.value !== 'save_followup') return;
    event.preventDefault();
    if (followUpSaving) {
      announce('A follow-up is already saving. Try again in a moment.');
      return;
    }
    const form = event.target;
    const body = new FormData(form);
    body.set('action', 'save_followup');
    followUpSaving = button.disabled = true;
    try {
      const response = await fetch(location.href, {method: 'POST', headers: {'X-Modevo-Followup': '1'}, body});
      const data = await response.json();
      if (!response.ok) throw Error(data.error || 'Could not save the follow-up.');
      dueFollowUpsPanel.innerHTML = data.dueHtml;
      const date = form.closest('details').querySelector('.followup-date');
      date.textContent = data.dateLabel ? ' · ' + data.dateLabel : '';
      if (filterForm.elements.status.value === 'due' && !data.isDue) {
        await loadQueue(new URL(location.href), false, true);
      }
      announce('Follow-up saved.');
    } catch (error) {
      announce(error instanceof SyntaxError ? 'Could not save the follow-up. Try again.' : error.message);
    } finally {
      followUpSaving = button.disabled = false;
    }
  });

  const notices = document.getElementById('open-notices');
  const showMore = document.getElementById('show-more-opens');
  const showFewer = document.getElementById('show-fewer-opens');
  const activityFeedback = document.getElementById('activity-feedback');
  const firstActivityPage = ${initialActivityLimit};
  let activityLimit = firstActivityPage;
  let activityRequest;
  let lastActivity = notices.innerHTML;
  showMore.hidden = ${!opens.hasMore};

  async function refreshEmailActivity(limit = activityLimit, manual = false) {
    if (!manual && (document.hidden || activityRequest)) return;
    activityRequest?.abort();
    const controller = new AbortController();
    activityRequest = controller;
    if (manual) {
      showMore.disabled = showFewer.disabled = true;
      activityFeedback.hidden = true;
    }
    try {
      const response = await fetch('/activity/opens?limit=' + limit, {cache: 'no-store', signal: controller.signal});
      if (!response.ok) throw Error();
      const data = await response.json();
      if (controller.signal.aborted) return;
      if (data.html !== lastActivity) {
        notices.innerHTML = data.html;
        lastActivity = data.html;
      }
      activityLimit = limit;
      showMore.hidden = !data.hasMore;
      showFewer.hidden = limit === firstActivityPage;
    } catch {
      if (manual && !controller.signal.aborted) {
        activityFeedback.textContent = 'Could not load email activity. Try again.';
        activityFeedback.hidden = false;
      }
    } finally {
      if (activityRequest === controller) {
        activityRequest = null;
        showMore.disabled = showFewer.disabled = false;
      }
    }
  }
  showMore.addEventListener('click', () => refreshEmailActivity(Math.min(${maxActivityLimit}, activityLimit + 10), true));
  showFewer.addEventListener('click', () => refreshEmailActivity(firstActivityPage, true));
  setInterval(refreshEmailActivity, 30000);

  const clientBookingLink = document.getElementById('client-booking-link').href;
  const bookingFeedback = document.getElementById('booking-feedback');
  const copyBookingLink = document.getElementById('copy-booking-link');
  copyBookingLink.hidden = !navigator.clipboard;
  copyBookingLink.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(clientBookingLink);
      bookingFeedback.textContent = 'Booking link copied.';
    } catch {
      bookingFeedback.textContent = 'Copy failed. You can copy the address from the booking page.';
    }
    bookingFeedback.hidden = false;
  });
  function enableBookingButtons() {
    for (const button of resultsPanel.querySelectorAll('[data-insert-booking][hidden]')) button.hidden = false;
  }
  enableBookingButtons();
  new MutationObserver(enableBookingButtons).observe(resultsPanel, {childList: true, subtree: true});
  resultsPanel.addEventListener('click', event => {
    const button = event.target.closest('[data-insert-booking]');
    if (!button) return;
    const message = button.form.elements.body;
    if (message.value.includes(clientBookingLink)) {
      announce('This draft already includes the booking link.');
      return;
    }
    const line = 'If you would rather talk, you can book a discovery call: ' + clientBookingLink;
    const body = message.value.trimEnd();
    const signature = /(?:^|\\n)Modevo Design\\s*\\nPlano, TX/.exec(body);
    const at = signature ? signature.index : body.length;
    const next = [body.slice(0, at).trimEnd(), line, body.slice(at).trimStart()].filter(Boolean).join('\\n\\n');
    if (next.length > message.maxLength) {
      announce('Shorten the draft before adding the booking link.');
      return;
    }
    message.value = next;
    message.focus({preventScroll: true});
    announce('Booking link inserted. Save the draft before sending.');
  });
</script>
</body>
</html>`, {headers});
}};
