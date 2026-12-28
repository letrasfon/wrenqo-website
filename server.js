// Minimal static server for the Wrenqo marketing site on Railway.
// Serves index.html for every page, plus sitemap.xml, robots.txt and llms.txt (AEO).
// POST /api/trial accepts trial signup requests and emails them to the team
// via Resend (RESEND_API_KEY env var) first, with Gmail SMTP
// (SMTP_USER / SMTP_PASS env vars, app password) as fallback.
// It also sends a confirmation email to the person who signed up.
// Every request is also appended to trial-requests.jsonl as a backup —
// but the Postgres trial_requests table (see the plan store below) is
// the PRIMARY store, because the container filesystem is wiped on
// every Railway redeploy and the jsonl file alone lost every trial
// (5 Dec 2026: the 28 Nov trial was gone, app said "No active plan").
// Resend sends over HTTPS, so it is not affected by the Railway network
// block that stops outbound SMTP to smtp.gmail.com.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const TRIAL_TO = process.env.TRIAL_TO || 'support@wrenqo.com';
const RESEND_API_KEY = process.env.RESEND_API_KEY || '';
// Paddle webhook secret (endpoint_secret_key from the Paddle notification
// destination). Set in Railway env vars once the destination is created.
// Without it, webhook signatures cannot be verified and events are refused.
const PADDLE_WEBHOOK_SECRET = process.env.PADDLE_WEBHOOK_SECRET || '';
// Polar webhook secret (from Polar Dashboard → Settings → Webhooks, shown
// when the endpoint is created). Set in Railway env vars. Polar signs with
// the Standard Webhooks scheme (HMAC-SHA256, base64 secret). Without the
// secret set, every Polar event is refused with 401.
const POLAR_WEBHOOK_SECRET = process.env.POLAR_WEBHOOK_SECRET || '';
// Sender shown on trial emails. Before the domain is verified in Resend,
// use the Resend default onboarding@resend.dev. After wrenqo.com is
// verified, set RESEND_FROM to e.g. 'Wrenqo <hello@wrenqo.com>'.
const RESEND_FROM = process.env.RESEND_FROM || 'Wrenqo <onboarding@resend.dev>';
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.pdf': 'application/pdf',
};

// Static files served from disk (favicon set, 2026-11-25).
const STATIC_FILES = new Set(['/favicon.ico', '/favicon-16x16.png', '/favicon-32x32.png', '/apple-touch-icon.png', '/assets/wrenqo-small-shop-playbook.pdf']);

// Valid page paths (49). Any other GET path returns a real 404 instead of
// the homepage (soft-404 fix, 2026-11-10).
const PAGE_PATHS = new Set(['/', '/about-us', '/appliance-repair-software', '/blog', '/blog/flat-rate-pricing-guide', '/blog/same-day-invoicing', '/blog/how-to-choose-field-service-software', '/blog/per-technician-pricing-cost', '/blog/recurring-service-routes', '/blog/working-offline-no-signal', '/cleaning-business-software', '/contact-us', '/customer-portal', '/delete-account', '/electrical-contractor-software', '/faqs', '/field-service-software-by-trade', '/field-service-software-features', '/field-service-software-pricing', '/field-service-software-setup', '/flat-rate-price-book-software', '/garage-door-software', '/handyman-software', '/help', '/help/backup-and-restore', '/help/build-price-book', '/help/cancel-subscription', '/help/customer-portal', '/help/delete-your-account', '/help/export-data-and-cancel', '/help/five-minute-setup', '/help/import-customers', '/help/invite-your-team', '/help/job-costs-and-profit', '/help/online-booking', '/help/recurring-jobs', '/help/send-first-invoice', '/help/sign-in-with-email-code', '/help/signatures-and-payments', '/help/start-free-trial', '/help/track-warranties', '/help/web-dashboard', '/hvac-software', '/invoicing-software-for-contractors', '/lawn-care-software', '/locksmith-software', '/offline-field-service-app', '/online-booking-software', '/pest-control-software', '/plumbing-software', '/pool-service-software', '/privacy-policy', '/quickbooks-field-service-software', '/recurring-jobs-software', '/refund-policy', '/roadmap', '/roofing-contractor-software', '/scheduling-dispatch-software', '/security', '/changelog', '/terms-of-service', '/web-dashboard', '/work-order-software', '/wrenqo-vs-housecall-pro', '/wrenqo-vs-jobber', '/field-service-management-software', '/field-service-management-software-for-small-business', '/home-service-software', '/job-management-software', '/field-service-scheduling-software', '/estimating-software', '/contractor-software', '/landscaping-business-software', '/carpet-cleaning-software', '/tree-service-software', '/chimney-sweep-software', '/window-cleaning-software', '/painting-contractor-software', '/septic-service-software', '/snow-removal-software', '/pressure-washing-software']);

// ---- Server-side per-page title/meta (2026-12-19) ----
// The SPA sets document.title/meta via JS, but crawlers and social
// scrapers read the served HTML, which used to carry one generic
// (homepage) title/meta for every page. Fix: parse the page data
// (PATHS, SEO, FEATURES, TRADES, COMPARES, POSTS, GUIDES) straight
// out of index.html and inject each page's own title, meta
// description, og:title, og:description, og:url and canonical into
// the HTML before serving it. Parsing index.html (instead of a
// hand-copied table here) keeps the two in sync automatically.
// Homepage/unknown paths keep the defaults already in index.html.
// The robots noindex rule mirrors the client exactly: Help Center
// hub, Terms, Refund, Contact and Delete Account only.
const NOINDEX_PATHS = new Set(['/help', '/terms-of-service', '/refund-policy', '/contact-us', '/delete-account']);
let indexCache = { mtimeMs: 0, html: null, metaByPath: null };

function extractJsLiteral(src, name) {
  const m = new RegExp('var\\s+' + name + '\\s*=\\s*').exec(src);
  if (!m) return null;
  const start = m.index + m[0].length;
  const open = src[start];
  const close = open === '[' ? ']' : '}';
  let depth = 0, inStr = false, esc = false;
  for (let j = start; j < src.length; j++) {
    const c = src[j];
    if (inStr) { if (esc) esc = false; else if (c === '\\') esc = true; else if (c === '"') inStr = false; continue; }
    if (c === '"') { inStr = true; continue; }
    if (c === open) depth++;
    else if (c === close) { depth--; if (depth === 0) return src.slice(start, j + 1); }
  }
  return null;
}

function buildMetaByPath(html) {
  const lit = (name) => { const s = extractJsLiteral(html, name); return s ? eval('(' + s + ')') : null; };
  const PATHS = lit('PATHS'), SEO = lit('SEO');
  const FEATURES = lit('FEATURES') || [], TRADES = lit('TRADES') || [],
        COMPARES = lit('COMPARES') || [], POSTS = lit('POSTS') || [], GUIDES = lit('GUIDES') || [];
  if (!PATHS || !SEO) return null;
  const bySlug = (arr, s) => arr.find((x) => x.slug === s);
  const map = {};
  for (const [token, p] of Object.entries(PATHS)) {
    let title = null, desc = null, item = null;
    if (token.startsWith('feature-')) item = bySlug(FEATURES, token.slice(8));
    else if (token.startsWith('trade-')) item = bySlug(TRADES, token.slice(6));
    else if (token.startsWith('compare-')) item = bySlug(COMPARES, token.slice(8));
    else if (token.startsWith('post-')) item = bySlug(POSTS, token.slice(5));
    else if (token.startsWith('guide-')) item = bySlug(GUIDES, token.slice(6));
    if (item) { title = item.seoTitle || item.title; desc = item.meta; }
    else if (SEO[token]) { title = SEO[token].title; desc = SEO[token].desc; }
    if (title && desc) map['/' + p] = { title, desc };
  }
  return map;
}

function getIndex() {
  const file = path.join(__dirname, 'index.html');
  const stat = fs.statSync(file);
  if (!indexCache.html || stat.mtimeMs !== indexCache.mtimeMs) {
    const html = fs.readFileSync(file, 'utf8');
    let metaByPath = null;
    try { metaByPath = buildMetaByPath(html); }
    catch (e) { console.error('title/meta parse failed, serving defaults', e); }
    indexCache = { mtimeMs: stat.mtimeMs, html, metaByPath };
  }
  return indexCache;
}

function escapeHtmlAttr(s) {
  return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function injectPageMeta(html, urlPath, metaByPath) {
  const meta = metaByPath && metaByPath[urlPath];
  if (!meta) return html; // homepage handled by map too; unknown = defaults
  const url = 'https://wrenqo.com' + (urlPath === '/' ? '/' : urlPath);
  const ogTitle = meta.title.replace(' | Wrenqo', '');
  let out = html;
  out = out.replace(/<title>[^<]*<\/title>/, '<title>' + escapeHtmlAttr(meta.title) + '</title>');
  out = out.replace(/<meta name="description" content="[^"]*" \/>/,
    '<meta name="description" content="' + escapeHtmlAttr(meta.desc) + '" />');
  out = out.replace(/<link rel="canonical" href="[^"]*" \/>/,
    '<link rel="canonical" href="' + url + '" />');
  out = out.replace(/<meta property="og:title" content="[^"]*" \/>/,
    '<meta property="og:title" content="' + escapeHtmlAttr(ogTitle) + '" />');
  out = out.replace(/<meta property="og:description" content="[^"]*" \/>/,
    '<meta property="og:description" content="' + escapeHtmlAttr(meta.desc) + '" />');
  out = out.replace(/<meta property="og:url" content="[^"]*" \/>/,
    '<meta property="og:url" content="' + url + '" />');

  if (urlPath === '/field-service-software-pricing') {
    out = out.replace('</head>', '<script type="application/ld+json">' + "{\"@context\": \"https://schema.org\", \"@type\": \"FAQPage\", \"mainEntity\": [{\"@type\": \"Question\", \"name\": \"Is there a cheaper alternative to Jobber or Housecall Pro for a small shop?\", \"acceptedAnswer\": {\"@type\": \"Answer\", \"text\": \"Yes. Wrenqo is built as a simpler, cheaper alternative for shops with 1 to 10 technicians: one plan at $39 per month flat for the whole shop, with scheduling, dispatch, quoting, online booking, a customer portal, recurring jobs and invoicing included. There are no per-technician fees, no higher tier to unlock core features, no setup fee and no contract. It does not yet have live GPS team tracking or a direct QuickBooks sync (invoices export to QuickBooks as CSV today), so shops that need those two things today should weigh that.\"}}, {\"@type\": \"Question\", \"name\": \"What does field service software cost for a shop with 3 technicians?\", \"acceptedAnswer\": {\"@type\": \"Answer\", \"text\": \"With Wrenqo, $39 per month total \\u2014 the same flat price for 1 technician or 10. There is no per-technician charge, so a 3-technician shop pays $39, not $39 times three. The plan includes scheduling, dispatch, quoting, invoicing, online booking, recurring jobs and full offline mode, with a 14-day free trial that needs no credit card.\"}}, {\"@type\": \"Question\", \"name\": \"Is there an offline invoicing app for plumbers and other trades with no signal?\", \"acceptedAnswer\": {\"@type\": \"Answer\", \"text\": \"Yes. Wrenqo works fully offline: job cards, quotes, photos, voice notes and invoices work with zero cell signal \\u2014 in basements, crawlspaces and rural areas \\u2014 and sync when you are back in coverage. It is built for plumbing, HVAC, electrical and other home-service shops with 1 to 10 technicians, at $39 per month flat.\"}}, {\"@type\": \"Question\", \"name\": \"Can I cancel anytime?\", \"acceptedAnswer\": {\"@type\": \"Answer\", \"text\": \"Yes. There is no contract. Cancel anytime using the manage link in your Polar receipt email, or email support@wrenqo.com. Payments carry a 14-day money-back guarantee, and you can export all your data as CSV before you go.\"}}]}" + '<\/script></head>');
  }
  if (NOINDEX_PATHS.has(urlPath)) {
    out = out.replace(/<meta name="robots" id="robotsMeta" content="[^"]*" \/>/,
      '<meta name="robots" id="robotsMeta" content="noindex, follow" />');
  }
  return out;
}

let transporter = null;
function getTransporter() {
  if (transporter) return transporter;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!user || !pass) return null;
  const nodemailer = require('nodemailer');
  transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: { user, pass },
    connectionTimeout: 5000,
    greetingTimeout: 5000,
    socketTimeout: 5000,
  });
  return transporter;
}

// Send one email through the Resend HTTP API. Resolves true on success.
async function sendViaResend(to, subject, text) {
  if (!RESEND_API_KEY) return false;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);
  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + RESEND_API_KEY,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ from: RESEND_FROM, to, subject, text }),
      signal: controller.signal,
    });
    if (!res.ok) {
      console.error('resend send failed', res.status, await res.text().catch(() => ''));
      return false;
    }
    return true;
  } catch (err) {
    console.error('resend send error', err);
    return false;
  } finally {
    clearTimeout(timer);
  }
}

// Callback-style wrapper so the SMTP fallback can reuse the same shape.
function sendMailSmtp(to, subject, text) {
  return new Promise((resolve) => {
    const tx = getTransporter();
    if (!tx) return resolve(false);
    tx.sendMail({ from: process.env.SMTP_USER, to, subject, text }, (err) => {
      if (err) {
        console.error('trial mail failed', err);
        return resolve(false);
      }
      resolve(true);
    });
  });
}

function handleTrial(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 10000) req.destroy();
  });
  req.on('end', async () => {
    let data = {};
    try {
      data = JSON.parse(body || '{}');
    } catch (e) {
      /* ignore malformed JSON */
    }
    const email = String(data.email || '').trim();
    if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'valid email required' }));
    }
    // Trial-abuse rule (P1 §6 — ENFORCED, not flag-only): one free
    // trial per business. A repeat is a signup with the SAME EMAIL as an
    // earlier request (any device), or the same IP / device fingerprint
    // under a different email. A repeat gets NO new trial: the attempt is
    // logged with trialBlocked:true (planForEmail skips blocked records,
    // so a blocked signup can never create a trial window), the team is
    // told, and the customer is told to sign in with the original email
    // or subscribe. The trial itself is never blocked — only the free
    // trial. A shared IP can false-match (one office, one IP); the
    // pay-anyway path stays open and support can whitelist a genuine
    // second business (the team email says so).
    const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    const ip = forwarded || (req.socket && req.socket.remoteAddress) || '';
    const deviceFingerprint = String(data.deviceFingerprint || '').trim();
    const emailLower = email.toLowerCase();
    let repeatEmail = false;
    let repeatDevice = false;
    let existingTrialEndsAt = null;
    // Prior records come from BOTH stores: Postgres is the primary
    // store now, the jsonl file is the backup. Either store can prove
    // a repeat — the union keeps the one-trial-per-business rule exact
    // across deploys. Sorted oldest-first so the earliest non-blocked
    // record governs the trial window, as before.
    let priorRecords = [];
    try {
      const logPath = path.join(__dirname, 'trial-requests.jsonl');
      if (fs.existsSync(logPath)) {
        const lines = fs.readFileSync(logPath, 'utf8').split('\n');
        for (const line of lines) {
          if (!line.trim()) continue;
          try { priorRecords.push(JSON.parse(line)); } catch (e) { /* skip bad line */ }
        }
      }
    } catch (e) {
      /* log unreadable — treat as first trial */
    }
    try {
      priorRecords = priorRecords.concat(await readTrialRowsFromDb(emailLower, ip, deviceFingerprint));
    } catch (e) {
      /* DB unavailable — the jsonl records above still apply */
    }
    priorRecords.sort((a, b) => String((a && a.at) || '').localeCompare(String((b && b.at) || '')));
    for (const prev of priorRecords) {
      if (!prev) continue;
      if (String(prev.email || '').trim().toLowerCase() === emailLower) {
        repeatEmail = true;
        // Earliest NON-blocked record governs the email's trial
        // window (one trial per email, never extended by repeats).
        if (!prev.trialBlocked && existingTrialEndsAt === null) {
          const start = new Date(prev.at || '').getTime();
          if (!isNaN(start)) {
            existingTrialEndsAt = new Date(start + 14 * 24 * 3600 * 1000).toISOString();
          }
        }
      }
      if ((ip && prev.ip === ip) || (deviceFingerprint && prev.deviceFingerprint === deviceFingerprint)) {
        repeatDevice = true;
      }
    }
    const trialBlocked = repeatEmail || repeatDevice;
    const repeatReason = repeatEmail ? 'same_email' : (repeatDevice ? 'same_device' : null);
    const repeatTrial = trialBlocked;
    const record = {
      at: new Date().toISOString(),
      email,
      shopName: String(data.shopName || ''),
      trade: String(data.trade || ''),
      techs: String(data.techs || ''),
      ip,
      deviceFingerprint,
      repeatTrial,
      // P1 §6: a blocked repeat is logged but must never create a trial
      // window — planForEmail skips records with trialBlocked:true.
      trialBlocked,
      repeatReason,
    };
    // Postgres is the primary store now (survives redeploys); the
    // jsonl append below stays as the backup. Best-effort: a DB
    // failure never blocks the signup — the record is still in the
    // file and the emails below still go out.
    await insertTrialRow(record);
    // Always log the request (backup) even if mail is not configured.
    fs.appendFile(
      path.join(__dirname, 'trial-requests.jsonl'),
      JSON.stringify(record) + '\n',
      () => {}
    );
    const teamLines = [
      'New Wrenqo free-trial request',
      '',
      'Email: ' + record.email,
      'Shop name: ' + (record.shopName || '-'),
      'Trade: ' + (record.trade || '-'),
      'Technicians: ' + (record.techs || '-'),
      'IP: ' + (record.ip || '-'),
      'Device fingerprint: ' + (record.deviceFingerprint || '-'),
      'Received: ' + record.at,
    ];
    if (trialBlocked) {
      teamLines.push('', 'ENFORCED (P1 §6): this signup got NO new trial (' + (repeatReason === 'same_email' ? 'same email as an earlier trial' : 'same IP/device as an earlier trial, different email') + '). The customer was told to sign in with the original email or subscribe. Reply only if this is a genuinely different business — support can whitelist it.');
    }
    const teamText = teamLines.join('\n');
    const teamSubject = (repeatTrial ? 'REPEAT TRIAL? ' : '') + 'New free-trial request: ' + record.email;
    // P1 §6: a blocked repeat gets a different confirmation — never the
    // "your trial is already active" text, which would be a lie for a
    // signup that started no trial. The pay-anyway path stays open in
    // every blocked message.
    const trialEndsAt = trialBlocked
      ? (repeatReason === 'same_email' ? existingTrialEndsAt : null)
      : new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString();
    let confirmSubject = 'Your Wrenqo trial request is received';
    let confirmText;
    if (trialBlocked && repeatReason === 'same_email' && existingTrialEndsAt && new Date(existingTrialEndsAt).getTime() > Date.now()) {
      confirmSubject = 'Your Wrenqo trial is already running';
      confirmText = [
        'Hi,',
        '',
        'You already started a free trial with this email. Your trial',
        'runs until ' + new Date(existingTrialEndsAt).toDateString() + ' —',
        'open the Wrenqo app and sign in with this email to keep using',
        'it. A second free trial can\'t be started for the same email.',
        '',
        'Questions? Reply to this email or write to support@wrenqo.com.',
        '',
        'Thanks,',
        'The Wrenqo team',
      ].join('\n');
    } else if (trialBlocked && repeatReason === 'same_email') {
      confirmSubject = 'Your Wrenqo trial has ended — subscribe to continue';
      confirmText = [
        'Hi,',
        '',
        'Your free trial with this email has ended. To keep using',
        'Wrenqo, subscribe for $39/month at',
        'https://wrenqo.com/field-service-software-pricing — your jobs',
        'and customers stay on your phone.',
        '',
        'Questions? Reply to this email or write to support@wrenqo.com.',
        '',
        'Thanks,',
        'The Wrenqo team',
      ].join('\n');
    } else if (trialBlocked) {
      confirmSubject = 'This device already used a Wrenqo free trial';
      confirmText = [
        'Hi,',
        '',
        'This device already used a free trial of Wrenqo. Sign in with',
        'the email you used for that trial, or subscribe for $39/month',
        'at https://wrenqo.com/field-service-software-pricing to start',
        'using Wrenqo.',
        '',
        'If this is a genuinely different business sharing one device',
        'or internet connection, reply to this email and we will sort',
        'it out.',
        '',
        'Questions? Reply to this email or write to support@wrenqo.com.',
        '',
        'Thanks,',
        'The Wrenqo team',
      ].join('\n');
    } else {
      confirmText = [
        'Hi,',
        '',
        'Thanks for requesting a free 14-day trial of Wrenqo.',
        '',
        'Your trial is already active — no waiting.',
        '',
        'Open the Wrenqo app and sign in with this email to start',
        'using it. Your 14 days started the moment you signed up.',
        '',
        'What is Wrenqo? Field-service software for small home-service',
        'shops - scheduling, dispatch, invoicing and payments in one',
        'app, $39/month flat.',
        '',
        'Questions? Reply to this email or write to support@wrenqo.com.',
        '',
        'Thanks,',
        'The Wrenqo team',
      ].join('\n');
    }
    // Try Resend first, then Gmail SMTP as fallback.
    let teamSent = await sendViaResend(TRIAL_TO, teamSubject, teamText);
    if (!teamSent) {
      teamSent = await sendMailSmtp(TRIAL_TO, teamSubject, teamText);
    }
    if (!teamSent) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, mailed: false, trialGranted: !trialBlocked, trialBlocked, repeatReason, trialEndsAt }));
    }
    // Best-effort confirmation email to the customer.
    let confirmSent = await sendViaResend(
      record.email,
      confirmSubject,
      confirmText
    );
    if (!confirmSent) {
      confirmSent = await sendMailSmtp(
        record.email,
        confirmSubject,
        confirmText
      );
    }
    if (!confirmSent) console.error('trial confirm mail failed');
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, mailed: !!confirmSent, trialGranted: !trialBlocked, trialBlocked, repeatReason, trialEndsAt }));
  });
}

// POST /api/feedback: feedback / problem reports from the site's feedback
// form. Emails the team via Resend first, Gmail SMTP as fallback, and logs
// every report to feedback.jsonl as a backup.
function handleFeedback(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 10000) req.destroy();
  });
  req.on('end', async () => {
    let data = {};
    try {
      data = JSON.parse(body || '{}');
    } catch (e) {
      /* ignore malformed JSON */
    }
    const email = String(data.email || '').trim();
    const message = String(data.message || '').trim();
    if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || !message) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'valid email and message required' }));
    }
    const record = {
      at: new Date().toISOString(),
      name: String(data.name || ''),
      email,
      page: String(data.page || ''),
      message,
    };
    fs.appendFile(
      path.join(__dirname, 'feedback.jsonl'),
      JSON.stringify(record) + '\n',
      () => {}
    );
    const text = [
      'New Wrenqo feedback / problem report',
      '',
      'Name: ' + (record.name || '-'),
      'Email: ' + record.email,
      'Page: ' + (record.page || '-'),
      'Received: ' + record.at,
      '',
      record.message,
    ].join('\n');
    let sent = await sendViaResend(TRIAL_TO, 'Wrenqo feedback from ' + record.email, text);
    if (!sent) {
      sent = await sendMailSmtp(TRIAL_TO, 'Wrenqo feedback from ' + record.email, text);
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, mailed: sent }));
  });
}

// POST /api/paddle/webhook: Paddle webhook endpoint (Stage 3).
// Verifies the Paddle-Signature header (HMAC-SHA256 over ts + ':' + raw
// body, keyed by PADDLE_WEBHOOK_SECRET) before trusting any event.
// On a completed payment or an active subscription, marks the customer
// email as Pro in pro-customers.jsonl and emails the team, so the app can
// unlock that email via Email + OTP / Magic Link. Without the secret set,
// every event is refused with 401 — the endpoint is inert until the
// notification destination is created in Paddle and the secret is set.
function verifyPaddleSignature(rawBody, signatureHeader) {
  if (!PADDLE_WEBHOOK_SECRET || !signatureHeader) return false;
  const parts = {};
  for (const piece of String(signatureHeader).split(';')) {
    const idx = piece.indexOf('=');
    if (idx > 0) parts[piece.slice(0, idx).trim()] = piece.slice(idx + 1).trim();
  }
  if (!parts.ts || !parts.h1) return false;
  const expected = crypto
    .createHmac('sha256', PADDLE_WEBHOOK_SECRET)
    .update(parts.ts + ':' + rawBody)
    .digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(parts.h1, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function handlePaddleWebhook(req, res) {
  let rawBody = '';
  req.on('data', (chunk) => {
    rawBody += chunk;
    if (rawBody.length > 100000) req.destroy();
  });
  req.on('end', async () => {
    if (!verifyPaddleSignature(rawBody, req.headers['paddle-signature'])) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid signature' }));
    }
    let event = null;
    try {
      event = JSON.parse(rawBody);
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid json' }));
    }
    const eventType = String(event.event_type || '');
    const data = event.data || {};
    const customerEmail =
      String((data.customer && data.customer.email) || '') ||
      String((data.billing_details && data.billing_details.email) || '');
    const record = {
      at: new Date().toISOString(),
      event_type: eventType,
      event_id: String(event.event_id || ''),
      customer_email: customerEmail,
      subscription_id: String(data.subscription_id || (data.subscription && data.subscription.id) || ''),
      transaction_id: String(data.id || ''),
      status: String(data.status || ''),
    };
    fs.appendFile(
      path.join(__dirname, 'paddle-webhooks.jsonl'),
      JSON.stringify(record) + '\n',
      () => {}
    );
    // Paid events unlock the customer: transaction completed, or a
    // subscription created/activated. Anything else is logged only.
    const paidEvent =
      eventType === 'transaction.completed' ||
      eventType === 'subscription.created' ||
      eventType === 'subscription.activated';
    if (paidEvent && customerEmail) {
      fs.appendFile(
        path.join(__dirname, 'pro-customers.jsonl'),
        JSON.stringify({
          at: record.at,
          email: customerEmail,
          subscription_id: record.subscription_id,
          transaction_id: record.transaction_id,
          event_type: eventType,
        }) + '\n',
        () => {}
      );
      // Postgres is the primary store now (survives redeploys); the
      // jsonl append above stays as the backup.
      await insertProRow({
        at: record.at,
        email: customerEmail,
        source: 'paddle',
        subscription_id: record.subscription_id,
        transaction_id: record.transaction_id,
        event_type: eventType,
        removed: false,
      });
      const text = [
        'Wrenqo payment received — customer unlocked (Pro)',
        '',
        'Email: ' + customerEmail,
        'Event: ' + eventType,
        'Subscription: ' + (record.subscription_id || '-'),
        'Transaction: ' + (record.transaction_id || '-'),
        'Received: ' + record.at,
      ].join('\n');
      let sent = await sendViaResend(TRIAL_TO, 'Wrenqo payment: ' + customerEmail, text);
      if (!sent) {
        sent = await sendMailSmtp(TRIAL_TO, 'Wrenqo payment: ' + customerEmail, text);
      }
      if (!sent) console.error('paddle webhook team mail failed');
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
}

// POST /api/polar/webhook: Polar webhook endpoint.
// Polar signs events with the Standard Webhooks scheme: HMAC-SHA256 keyed
// by the base64-decoded endpoint secret over
// "<webhook-id>.<webhook-timestamp>.<raw body>", delivered base64-encoded
// in the webhook-signature header as "v1,<signature>". The timestamp is
// never used to reject a delivery (Polar retries old events and header
// formats vary) — the HMAC signature itself is the authenticity check.
// On order.paid or
// subscription.active, marks the customer email as Pro in
// pro-customers.jsonl and emails the team (same unlock list the app reads
// via Email + OTP / Magic Link). Cancellations/revocations are logged and
// emailed so access can be removed. Without POLAR_WEBHOOK_SECRET set,
// every event is refused with 401 — the endpoint is inert until the
// endpoint is created in Polar and the secret is set in Railway.
// Polar shows the endpoint secret in a few possible shapes (plain base64,
// or prefixed, e.g. "whsec_..." / "polar_whs_..."). Build every plausible
// HMAC key from the configured secret and accept a signature matching any
// of them — each check is still a full HMAC verification, so trying the
// encodings does not weaken security.
function polarSecretKeys() {
  if (!POLAR_WEBHOOK_SECRET) return [];
  const s = POLAR_WEBHOOK_SECRET.trim();
  const keys = [];
  const push = (buf) => {
    if (buf && buf.length > 0 && !keys.some((k) => k.equals(buf))) keys.push(buf);
  };
  push(Buffer.from(s, 'utf8'));
  try { push(Buffer.from(s, 'base64')); } catch (e) { /* ignore */ }
  try { push(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64')); } catch (e) { /* ignore */ }
  if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) push(Buffer.from(s, 'hex'));
  for (const prefix of ['whsec_', 'polar_whs_']) {
    if (s.startsWith(prefix)) {
      const rest = s.slice(prefix.length);
      push(Buffer.from(rest, 'utf8'));
      try { push(Buffer.from(rest, 'base64')); } catch (e) { /* ignore */ }
      try { push(Buffer.from(rest.replace(/-/g, '+').replace(/_/g, '/'), 'base64')); } catch (e) { /* ignore */ }
      if (/^[0-9a-fA-F]+$/.test(rest) && rest.length % 2 === 0) push(Buffer.from(rest, 'hex'));
    }
  }
  return keys;
}

function verifyPolarSignature(rawBody, headers) {
  const keys = polarSecretKeys();
  if (!keys.length) return false;
  const msgId = String(headers['webhook-id'] || '');
  const timestamp = String(headers['webhook-timestamp'] || '');
  const signatureHeader = String(headers['webhook-signature'] || '');
  if (!msgId || !timestamp || !signatureHeader) return false;
  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) return false;
  // No timestamp-window rejection: Polar retries can carry old
  // timestamps; the HMAC check below is the real gate.
  // Header may carry several space-separated "v1,<sig>" entries.
  const candidates = [];
  for (const entry of signatureHeader.split(' ')) {
    const comma = entry.indexOf(',');
    if (comma < 0) continue;
    if (entry.slice(0, comma) !== 'v1') continue;
    candidates.push(Buffer.from(entry.slice(comma + 1), 'utf8'));
  }
  if (!candidates.length) return false;
  for (const key of keys) {
    const expected = Buffer.from(
      crypto
        .createHmac('sha256', key)
        .update(msgId + '.' + timestamp + '.' + rawBody)
        .digest('base64'),
      'utf8'
    );
    for (const candidate of candidates) {
      if (candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected)) {
        return true;
      }
    }
  }
  return false;
}

function handlePolarWebhook(req, res) {
  let rawBody = '';
  req.on('data', (chunk) => {
    rawBody += chunk;
    if (rawBody.length > 100000) req.destroy();
  });
  req.on('end', async () => {
    if (!verifyPolarSignature(rawBody, req.headers)) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid signature' }));
    }
    let event = null;
    try {
      event = JSON.parse(rawBody);
    } catch (e) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: false, error: 'invalid json' }));
    }
    const eventType = String(event.type || '');
    const data = event.data || {};
    const customerEmail =
      String((data.customer && data.customer.email) || '') ||
      String(data.customer_email || '');
    const record = {
      at: new Date().toISOString(),
      event_type: eventType,
      customer_email: customerEmail,
      subscription_id: String(data.subscription_id || data.id || ''),
      order_id: String(data.id || ''),
      status: String(data.status || ''),
    };
    fs.appendFile(
      path.join(__dirname, 'polar-webhooks.jsonl'),
      JSON.stringify(record) + '\n',
      () => {}
    );
    // Paid events unlock the customer. Anything else is logged only,
    // except cancellations/revocations, which also email the team so
    // access can be removed by hand.
    const paidEvent = eventType === 'order.paid' || eventType === 'subscription.active';
    const endedEvent =
      eventType === 'subscription.revoked' ||
      eventType === 'subscription.canceled' ||
      eventType === 'order.refunded';
    if (paidEvent && customerEmail) {
      fs.appendFile(
        path.join(__dirname, 'pro-customers.jsonl'),
        JSON.stringify({
          at: record.at,
          email: customerEmail,
          source: 'polar',
          subscription_id: record.subscription_id,
          order_id: record.order_id,
          event_type: eventType,
        }) + '\n',
        () => {}
      );
      // Postgres is the primary store now (survives redeploys); the
      // jsonl append above stays as the backup.
      await insertProRow({
        at: record.at,
        email: customerEmail,
        source: 'polar',
        subscription_id: record.subscription_id,
        order_id: record.order_id,
        event_type: eventType,
        removed: false,
      });
      const text = [
        'Wrenqo payment received via Polar — customer unlocked (Pro)',
        '',
        'Email: ' + customerEmail,
        'Event: ' + eventType,
        'Reference: ' + (record.subscription_id || record.order_id || '-'),
        'Received: ' + record.at,
      ].join('\n');
      let sent = await sendViaResend(TRIAL_TO, 'Wrenqo payment (Polar): ' + customerEmail, text);
      if (!sent) {
        sent = await sendMailSmtp(TRIAL_TO, 'Wrenqo payment (Polar): ' + customerEmail, text);
      }
      if (!sent) console.error('polar webhook team mail failed');
    } else if (endedEvent && customerEmail) {
      // Record the removal too: plan checks read the LATEST record per
      // email, so this grant/revoke history stays correct on its own.
      fs.appendFile(
        path.join(__dirname, 'pro-customers.jsonl'),
        JSON.stringify({
          at: record.at,
          email: customerEmail,
          source: 'polar',
          event_type: eventType,
          removed: true,
        }) + '\n',
        () => {}
      );
      // Postgres is the primary store now (survives redeploys); the
      // jsonl append above stays as the backup.
      await insertProRow({
        at: record.at,
        email: customerEmail,
        source: 'polar',
        event_type: eventType,
        removed: true,
      });
      const text = [
        'Wrenqo Pro access ended via Polar — remove Pro access',
        '',
        'Email: ' + customerEmail,
        'Event: ' + eventType,
        'Received: ' + record.at,
      ].join('\n');
      let sent = await sendViaResend(TRIAL_TO, 'Wrenqo subscription ended (Polar): ' + customerEmail, text);
      if (!sent) {
        sent = await sendMailSmtp(TRIAL_TO, 'Wrenqo subscription ended (Polar): ' + customerEmail, text);
      }
      if (!sent) console.error('polar webhook end mail failed');
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true }));
  });
}

// ---------------------------------------------------------------------------
// App sign-in (email one-time code) + plan status
//
// The app never sells anything (Google Play reader-app model): plans are
// bought on the website via Polar, and the app unlocks for the email that
// has an active plan. Flow: the app asks for a code (request-otp), we
// email a 6-digit code, the app sends it back (verify-otp) and receives a
// signed 30-day token. GET /api/auth/status with that token returns the
// plan for the token's email:
//   pro   — the latest pro_customers row (Postgres; written by the
//           Polar/Paddle webhooks) for the email is a grant, or the
//           Polar API (when POLAR_API_TOKEN is set) shows an
//           active/trialing subscription. The pro-customers.jsonl file
//           is only a backup now — it used to be the store, and every
//           Railway redeploy wiped it.
//   trial — earliest non-blocked trial_requests row (Postgres) for the
//           email + 14 days, falling back to trial-requests.jsonl when
//           Postgres has no row for that email.
// The signing key is AUTH_SECRET when set, else the Polar webhook secret
// (already configured). With neither set, the endpoints answer 503.
// Codes live in memory only (10-minute life, 5 attempts, 60-second resend
// cooldown) — fine on this single-container deployment.
// ---------------------------------------------------------------------------

const otpStore = new Map();
// Per-IP code-request limiter: the per-email 60-second cooldown stops
// bombing one inbox, this stops one source from bombing many inboxes
// (30 requests per IP per hour — far above any real shop's use).
const otpIpHits = new Map();
function otpIpAllowed(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '')
    .split(',')[0]
    .trim();
  const ip = forwarded || String(req.socket.remoteAddress || 'unknown');
  const now = Date.now();
  const hits = (otpIpHits.get(ip) || []).filter((t) => now - t < 3600000);
  if (hits.length >= 30) {
    otpIpHits.set(ip, hits);
    return false;
  }
  hits.push(now);
  otpIpHits.set(ip, hits);
  return true;
}
const otpLastSentAt = new Map();
const polarPlanCache = new Map();

function authKey() {
  return String(process.env.AUTH_SECRET || process.env.POLAR_WEBHOOK_SECRET || '');
}

function jsonRes(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function readJsonlRecords(fileName) {
  try {
    const p = path.join(__dirname, fileName);
    if (!fs.existsSync(p)) return [];
    const out = [];
    for (const line of fs.readFileSync(p, 'utf8').split('\n')) {
      if (!line.trim()) continue;
      try { out.push(JSON.parse(line)); } catch (e) { /* skip bad line */ }
    }
    return out;
  } catch (e) {
    return [];
  }
}

function issueAuthToken(email) {
  const payload = Buffer.from(JSON.stringify({
    email,
    exp: Math.floor(Date.now() / 1000) + 30 * 24 * 3600,
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', authKey()).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function verifyAuthToken(token) {
  const key = authKey();
  if (!key || !token) return null;
  const dot = String(token).lastIndexOf('.');
  if (dot < 0) return null;
  const payload = String(token).slice(0, dot);
  const sig = String(token).slice(dot + 1);
  const expected = crypto.createHmac('sha256', key).update(payload).digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.email || !data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return String(data.email);
  } catch (e) {
    return null;
  }
}

async function polarApiPlan(email) {
  const token = String(process.env.POLAR_API_TOKEN || '');
  if (!token) return null;
  const cached = polarPlanCache.get(email);
  if (cached && Date.now() - cached.at < 60000) return cached.plan;
  let plan = null;
  try {
    const headers = { Authorization: 'Bearer ' + token, Accept: 'application/json' };
    const custRes = await fetch(
      'https://api.polar.sh/v1/customers/?email=' + encodeURIComponent(email),
      { headers }
    );
    if (custRes.ok) {
      const custData = await custRes.json();
      const items = custData.items || [];
      const customer = Array.isArray(items) ? items[0] : null;
      if (customer && customer.id) {
        const subRes = await fetch(
          'https://api.polar.sh/v1/subscriptions/?customer_id=' +
            encodeURIComponent(customer.id) + '&limit=10',
          { headers }
        );
        if (subRes.ok) {
          const subData = await subRes.json();
          const subs = subData.items || [];
          let status = null;
          for (const s of subs) {
            if (s.status === 'active' || s.status === 'trialing') { status = s.status; break; }
            if (!status) status = String(s.status || '');
          }
          if (status) {
            plan = {
              pro: status === 'active' || status === 'trialing',
              subscriptionStatus: status,
            };
          }
        }
      }
    }
  } catch (e) {
    plan = null;
  }
  polarPlanCache.set(email, { at: Date.now(), plan });
  return plan;
}

// Cancel a customer's live Polar subscription(s) at the end of the current
// billing period. Polar has NO dedicated cancel endpoint: cancelling at
// period end is PATCH /v1/subscriptions/{id} with
// { "cancel_at_period_end": true } (scope subscriptions:write) — see
// https://polar.sh/docs/features/subscriptions/manage ("Every change on
// this page is one call to Update Subscription (PATCH /v1/subscriptions/{id}),
// except revoking") and
// https://polar.sh/docs/api-reference/subscriptions/update. The subscription
// stays `active` with its benefits until current_period_end and no renewal
// is created. Returns { outcome, subscriptionIds, reason? } where outcome is
// 'none' (no live subscription), 'already-cancelled' (every live
// subscription was already set to cancel at period end), 'end-of-period'
// (at least one subscription was just set to cancel), or 'failed' (Polar
// could not be reached or refused the request — the caller must NOT delete
// the account in that case, or billing would continue on a deleted account).
// P1 §7 (C17 hardening): a missing POLAR_API_TOKEN is now 'failed', NOT
// 'none' — the old code silently skipped the cancel entirely when the
// token was unset, so deletion proceeded with no Polar check at all.
// The live filter now also covers `past_due`, `unpaid` and `incomplete`
// (a past_due subscription can recover and bill again, so it must be
// cancelled too; `paused`/`canceled`/`incomplete_expired` bill nothing
// and are skipped). All customers for the email and all of their
// subscriptions are paged through (Polar defaults to 10 per page), and
// the PATCH response body is verified to actually carry
// cancel_at_period_end:true — a 200 alone is not proof the cancel stuck.
async function polarCancelAtPeriodEnd(email) {
  const token = String(process.env.POLAR_API_TOKEN || '');
  if (!token) {
    console.error('polar cancel FAILED: POLAR_API_TOKEN is missing — account deletion must be blocked, not skipped');
    return { outcome: 'failed', subscriptionIds: [], reason: 'polar_token_missing' };
  }
  const headers = {
    Authorization: 'Bearer ' + token,
    Accept: 'application/json',
    'Content-Type': 'application/json',
  };
  // Billable Polar subscription states. `paused` bills nothing, and
  // `canceled` / `incomplete_expired` are already dead.
  const CANCELLABLE = new Set(['active', 'trialing', 'past_due', 'unpaid', 'incomplete']);
  // Polar list endpoints page (default 10 per page, max 100). Follow
  // pagination so a second customer for the same email, or an 11th
  // subscription, is never missed.
  async function listAll(url) {
    const all = [];
    let page = 1;
    for (;;) {
      const sep = url.includes('?') ? '&' : '?';
      const res = await fetch(url + sep + 'limit=100&page=' + page, { headers });
      if (!res.ok) return { ok: false, status: res.status };
      const data = await res.json();
      const items = Array.isArray(data.items) ? data.items : [];
      all.push(...items);
      const maxPage = data.pagination && Number(data.pagination.max_page);
      if (!maxPage || page >= maxPage || items.length === 0) break;
      page += 1;
      if (page > 100) break; // safety valve — never loop forever
    }
    return { ok: true, items: all };
  }
  try {
    const customers = await listAll(
      'https://api.polar.sh/v1/customers/?email=' + encodeURIComponent(email)
    );
    if (!customers.ok) {
      return { outcome: 'failed', subscriptionIds: [], reason: 'customer lookup HTTP ' + customers.status };
    }
    const live = [];
    for (const customer of customers.items) {
      if (!customer || !customer.id) continue;
      const subs = await listAll(
        'https://api.polar.sh/v1/subscriptions/?customer_id=' + encodeURIComponent(customer.id)
      );
      if (!subs.ok) {
        return { outcome: 'failed', subscriptionIds: [], reason: 'subscription lookup HTTP ' + subs.status };
      }
      for (const s of subs.items) {
        if (s && CANCELLABLE.has(s.status)) live.push(s);
      }
    }
    if (live.length === 0) return { outcome: 'none', subscriptionIds: [] };
    const ids = live.map((s) => s.id);
    let cancelledAny = false;
    for (const s of live) {
      if (s.cancel_at_period_end) continue;
      const updRes = await fetch(
        'https://api.polar.sh/v1/subscriptions/' + encodeURIComponent(s.id),
        { method: 'PATCH', headers, body: JSON.stringify({ cancel_at_period_end: true }) }
      );
      if (!updRes.ok) {
        return { outcome: 'failed', subscriptionIds: ids, reason: 'cancel HTTP ' + updRes.status + ' for ' + s.id };
      }
      // Verify the PATCH actually took: the returned subscription must
      // carry cancel_at_period_end:true. A 200 with the flag still
      // false means Polar refused the change silently.
      let updBody = null;
      try { updBody = await updRes.json(); } catch (e) { /* non-JSON body */ }
      const confirmed =
        (updBody && updBody.cancel_at_period_end === true) ||
        (updBody && updBody.data && updBody.data.cancel_at_period_end === true);
      if (!confirmed) {
        return { outcome: 'failed', subscriptionIds: ids, reason: 'cancel not confirmed in PATCH response for ' + s.id };
      }
      cancelledAny = true;
    }
    return { outcome: cancelledAny ? 'end-of-period' : 'already-cancelled', subscriptionIds: ids };
  } catch (e) {
    return { outcome: 'failed', subscriptionIds: [], reason: String((e && e.message) || e) };
  }
}

// ------------------------------------------------- plan store (Postgres)
// Trials + Pro grants are user-facing plan state: they MUST survive a
// Railway redeploy. They used to live only in trial-requests.jsonl /
// pro-customers.jsonl in the container filesystem, and every redeploy
// (fresh container from the repo) wiped them — the 28 Nov 2026 trial
// for hellowrenqo@gmail.com was lost that way and the app answered
// "No active plan found for this email yet" for the correct email.
// The Postgres tables below are now the PRIMARY store; the jsonl
// appends stay as a backup/audit log. Every helper here is fail-soft:
// with no DATABASE_URL, or a DB error, it returns null/false and the
// caller falls back to the jsonl file, exactly as before — a database
// outage must never block a trial signup or a plan check.
const PLAN_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS trial_requests (
  id SERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL,
  email TEXT NOT NULL,
  shop_name TEXT NOT NULL DEFAULT '',
  trade TEXT NOT NULL DEFAULT '',
  techs TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  device_fingerprint TEXT NOT NULL DEFAULT '',
  trial_blocked BOOLEAN NOT NULL DEFAULT false,
  repeat_reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS trial_requests_email_idx ON trial_requests (email);
CREATE INDEX IF NOT EXISTS trial_requests_ip_idx ON trial_requests (ip);
CREATE INDEX IF NOT EXISTS trial_requests_device_idx ON trial_requests (device_fingerprint);
CREATE TABLE IF NOT EXISTS pro_customers (
  id SERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL,
  email TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  subscription_id TEXT NOT NULL DEFAULT '',
  order_id TEXT NOT NULL DEFAULT '',
  transaction_id TEXT NOT NULL DEFAULT '',
  event_type TEXT NOT NULL DEFAULT '',
  removed BOOLEAN NOT NULL DEFAULT false,
  reason TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS pro_customers_email_idx ON pro_customers (email);
-- Restore the owner's own test-shop trial, wiped from the container
-- filesystem by the 3/4/5 Dec 2026 redeploys. The trial started in-app
-- on Sat 28 Nov 2026 (hellowrenqo@gmail.com, 'Wrenqo Test Shop',
-- Plumbing, 1 tech) and runs 14 days, ending Sat 12 Dec 2026. No exact
-- signup clock time was ever recorded, so the seed uses the START of
-- 28 Nov PKT (2026-11-28T00:00:00+05:00): the trial then ends at the
-- START of 12 Dec PKT — it can never run past 12 Dec, and the 11 Dec
-- subscribe-or-lapse decision deadline is untouched. Guarded: inserts
-- only when NO trial row exists yet for this email, so it is a no-op
-- on every later deploy and can never re-grant or extend a trial.
INSERT INTO trial_requests (at, email, shop_name, trade, techs, ip, device_fingerprint, trial_blocked, repeat_reason)
SELECT '2026-11-28T00:00:00+05:00'::timestamptz, 'hellowrenqo@gmail.com', 'Wrenqo Test Shop', 'Plumbing', '1', '', '', false, NULL
WHERE NOT EXISTS (SELECT 1 FROM trial_requests WHERE lower(email) = 'hellowrenqo@gmail.com');
`;
let planPool = null;
if (process.env.DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    planPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 5000,
    });
    planPool.on('error', (e) => console.error('plan pool idle error', e.message));
  } catch (e) {
    console.error('plan store disabled (init failed):', e.message);
    planPool = null;
  }
}
let planSchemaPromise = null;
function ensurePlanSchema() {
  if (!planPool) return Promise.resolve(false);
  if (!planSchemaPromise) {
    planSchemaPromise = planPool.query(PLAN_SCHEMA_SQL).then(
      () => true,
      (e) => {
        console.error('plan schema ensure failed:', e.message);
        planSchemaPromise = null; // let the next call retry
        return false;
      }
    );
  }
  return planSchemaPromise;
}
// Runs one plan-store query; returns rows, or null when the store is
// unavailable (no DATABASE_URL, schema not ready, or query failed).
// Callers treat null as "no Postgres rows" and fall back to jsonl.
async function planDbQuery(sql, params) {
  if (!planPool) return null;
  try {
    if (!(await ensurePlanSchema())) return null;
    const res = await planPool.query(sql, params);
    return res.rows || [];
  } catch (e) {
    console.error('plan store query failed:', e.message);
    return null;
  }
}
// Prior trial records for the abuse check, from Postgres (rows mapped
// to the jsonl record shape), earliest first. [] on any DB problem,
// so the caller still has the jsonl file.
async function readTrialRowsFromDb(emailLower, ip, deviceFingerprint) {
  const rows = await planDbQuery(
    `SELECT at, email, shop_name, trade, techs, ip, device_fingerprint, trial_blocked, repeat_reason
       FROM trial_requests
      WHERE lower(email) = $1 OR ($2 <> '' AND ip = $2) OR ($3 <> '' AND device_fingerprint = $3)
      ORDER BY at ASC, id ASC`,
    [emailLower, ip || '', deviceFingerprint || '']
  );
  if (!rows) return [];
  return rows.map((r) => ({
    at: r.at instanceof Date ? r.at.toISOString() : String(r.at || ''),
    email: r.email,
    shopName: r.shop_name,
    trade: r.trade,
    techs: r.techs,
    ip: r.ip,
    deviceFingerprint: r.device_fingerprint,
    trialBlocked: !!r.trial_blocked,
    repeatReason: r.repeat_reason || null,
  }));
}
// Best-effort insert of one trial record; never throws.
async function insertTrialRow(record) {
  if (!planPool) return false;
  const rows = await planDbQuery(
    `INSERT INTO trial_requests (at, email, shop_name, trade, techs, ip, device_fingerprint, trial_blocked, repeat_reason)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [record.at, record.email, record.shopName || '', record.trade || '', record.techs || '', record.ip || '', record.deviceFingerprint || '', !!record.trialBlocked, record.repeatReason || null]
  );
  return rows !== null;
}
// Earliest NON-blocked trial row for an email (the window that governs),
// or null when the store has none / is unavailable.
async function readEarliestTrialRowFromDb(emailLower) {
  const rows = await planDbQuery(
    `SELECT at FROM trial_requests WHERE lower(email) = $1 AND trial_blocked = false ORDER BY at ASC, id ASC LIMIT 1`,
    [emailLower]
  );
  if (!rows || !rows.length) return null;
  const at = rows[0].at;
  return at instanceof Date ? at.toISOString() : String(at || '');
}
// Latest Pro row for an email (grant or removal), or null.
async function readLatestProRowFromDb(emailLower) {
  const rows = await planDbQuery(
    `SELECT at, email, removed FROM pro_customers WHERE lower(email) = $1 ORDER BY at DESC, id DESC LIMIT 1`,
    [emailLower]
  );
  if (!rows || !rows.length) return null;
  return { at: rows[0].at, email: rows[0].email, removed: !!rows[0].removed };
}
// Best-effort insert of one Pro grant/removal row; never throws.
async function insertProRow(row) {
  if (!planPool) return false;
  const rows = await planDbQuery(
    `INSERT INTO pro_customers (at, email, source, subscription_id, order_id, transaction_id, event_type, removed, reason)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [row.at, row.email, row.source || '', row.subscription_id || '', row.order_id || '', row.transaction_id || '', row.event_type || '', !!row.removed, row.reason || null]
  );
  return rows !== null;
}

async function planForEmailOwn(rawEmail) {
  const email = String(rawEmail || '').trim().toLowerCase();
  let pro = false;
  let proSource = null;
  let subscriptionStatus = null;
  // Postgres is the primary store; the jsonl file is only consulted
  // when Postgres has no row for this email.
  let latest = await readLatestProRowFromDb(email);
  if (!latest) {
    for (const r of readJsonlRecords('pro-customers.jsonl')) {
      if (String(r.email || '').trim().toLowerCase() === email) latest = r;
    }
  }
  if (latest && !latest.removed) {
    pro = true;
    proSource = 'webhook';
    subscriptionStatus = 'active';
  }
  if (!pro) {
    const apiPlan = await polarApiPlan(email);
    if (apiPlan && apiPlan.pro) {
      pro = true;
      proSource = 'polar-api';
      subscriptionStatus = apiPlan.subscriptionStatus;
    } else if (apiPlan && apiPlan.subscriptionStatus) {
      subscriptionStatus = apiPlan.subscriptionStatus;
    }
  }
  let trialActive = false;
  let trialEndsAt = null;
  // Postgres first (earliest non-blocked row governs); jsonl only
  // when Postgres has no row for this email.
  const dbTrialAt = await readEarliestTrialRowFromDb(email);
  if (dbTrialAt) {
    const start = new Date(dbTrialAt).getTime();
    if (!isNaN(start)) {
      const end = start + 14 * 24 * 3600 * 1000;
      trialEndsAt = new Date(end).toISOString();
      trialActive = Date.now() < end;
    }
  } else {
    for (const r of readJsonlRecords('trial-requests.jsonl')) {
      if (String(r.email || '').trim().toLowerCase() !== email) continue;
      // P1 §6: a blocked repeat signup never creates a trial window.
      if (r.trialBlocked) continue;
      const start = new Date(r.at || '').getTime();
      if (isNaN(start)) continue;
      const end = start + 14 * 24 * 3600 * 1000;
      trialEndsAt = new Date(end).toISOString();
      trialActive = Date.now() < end;
      break; // earliest record governs — one trial per email
    }
  }
  return { pro, proSource, subscriptionStatus, trialActive, trialEndsAt };
}

// The plan for an email: its own trial / Pro grant first, else the plan
// of the business it belongs to as a team member. A member's own email
// has no trial and no subscription, so without this the status check
// returns no plan and the app gate keeps a joined member on "No active
// plan" forever — even after a successful invite-code join (10 Dec
// 2026: Waseem's email). The inheritance is one hop only: the owner's
// own plan is read, never another member's, so plans cannot chain
// through memberships. No trial window, Pro grant or Polar data is
// changed here — this only reads the owner's existing plan.
async function planForEmail(rawEmail) {
  const own = await planForEmailOwn(rawEmail);
  if (own.pro || own.trialActive) return own;
  const memberPlan = await planForBusinessMember(rawEmail);
  return memberPlan || own;
}

// The plan of the business an email belongs to as a non-owner member
// (dispatcher / technician), or null. The sync tenancy rule applies:
// an explicit join wins over the caller's own auto-created business,
// so a non-owner membership is preferred.
async function planForBusinessMember(rawEmail) {
  const email = String(rawEmail || '').trim().toLowerCase();
  const rows = await planDbQuery(
    `SELECT b.owner_email FROM members m
       JOIN businesses b ON b.id = m.business_id
      WHERE lower(m.email) = $1 AND m.role <> 'owner'
      ORDER BY (m.role = 'technician') DESC, m.joined_at ASC LIMIT 1`,
    [email]
  );
  if (!rows || !rows.length) return null;
  const ownerEmail = String(rows[0].owner_email || '').trim().toLowerCase();
  if (!ownerEmail || ownerEmail === email) return null;
  return planForEmailOwn(ownerEmail);
}

function handleAuthRequestOtp(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 10000) req.destroy();
  });
  req.on('end', async () => {
    if (!authKey()) return jsonRes(res, 503, { ok: false, error: 'auth not configured' });
    let data = {};
    try { data = JSON.parse(body || '{}'); } catch (e) { /* ignore */ }
    const email = String(data.email || '').trim().toLowerCase();
    if (!email || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return jsonRes(res, 400, { ok: false, error: 'valid email required' });
    }
    const lastSent = otpLastSentAt.get(email) || 0;
    if (Date.now() - lastSent < 60000) {
      return jsonRes(res, 429, { ok: false, error: 'wait a minute before asking for a new code' });
    }
    if (!otpIpAllowed(req)) {
      return jsonRes(res, 429, { ok: false, error: 'too many code requests — try again later' });
    }
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
    const hash = crypto.createHash('sha256').update(code + ':' + email).digest('hex');
    otpStore.set(email, {
      hash,
      expiresAt: Date.now() + 10 * 60 * 1000,
      attempts: 0,
      sentAt: Date.now(),
    });
    const text = [
      'Your Wrenqo sign-in code is: ' + code,
      '',
      'Enter this code in the Wrenqo app to sign in.',
      'The code is valid for 10 minutes.',
      '',
      'If you did not ask for this code, you can ignore this email.',
      '',
      'The Wrenqo team',
    ].join('\n');
    let sent = await sendViaResend(email, 'Your Wrenqo sign-in code', text);
    if (!sent) sent = await sendMailSmtp(email, 'Your Wrenqo sign-in code', text);
    if (!sent) {
      otpStore.delete(email);
      return jsonRes(res, 502, { ok: false, error: 'could not send the code email' });
    }
    otpLastSentAt.set(email, Date.now());
    return jsonRes(res, 200, { ok: true });
  });
}

function handleAuthVerifyOtp(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 10000) req.destroy();
  });
  req.on('end', async () => {
    if (!authKey()) return jsonRes(res, 503, { ok: false, error: 'auth not configured' });
    let data = {};
    try { data = JSON.parse(body || '{}'); } catch (e) { /* ignore */ }
    const email = String(data.email || '').trim().toLowerCase();
    const code = String(data.code || '').trim();
    const entry = otpStore.get(email);
    if (!entry) return jsonRes(res, 401, { ok: false, error: 'invalid or expired code' });
    if (Date.now() > entry.expiresAt) {
      otpStore.delete(email);
      return jsonRes(res, 401, { ok: false, error: 'invalid or expired code' });
    }
    entry.attempts += 1;
    if (entry.attempts > 5) {
      otpStore.delete(email);
      return jsonRes(res, 401, { ok: false, error: 'too many attempts — ask for a new code' });
    }
    const hash = crypto.createHash('sha256').update(code + ':' + email).digest('hex');
    const a = Buffer.from(hash, 'utf8');
    const b = Buffer.from(entry.hash, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return jsonRes(res, 401, { ok: false, error: 'invalid or expired code' });
    }
    otpStore.delete(email);
    const token = issueAuthToken(email);
    const plan = await planForEmail(email);
    return jsonRes(res, 200, { ok: true, token, email, plan });
  });
}

function handleAuthStatus(req, res) {
  const header = String(req.headers['authorization'] || '');
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const email = verifyAuthToken(token);
  if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
  planForEmail(email)
    .then((plan) => jsonRes(res, 200, { ok: true, email, plan }))
    .catch(() => jsonRes(res, 500, { ok: false, error: 'status check failed' }));
}

// POST /api/auth/delete-account (Bearer token) — Google Play requires an
// in-app account-deletion path. Cancels any live Polar subscription FIRST,
// at the end of the current billing period (the customer keeps what they
// paid for, no renewal is created). Only after the Polar cancel succeeds
// (or no live subscription exists) does it record the removal (plan checks
// read the LATEST pro-customers.jsonl record per email, so Pro access ends),
// log the deletion, clear any pending sign-in code for the email and email
// the team. If the Polar cancel fails, NOTHING is recorded and the handler
// answers 502 { ok:false, error:'polar_cancel_failed' } so the app can block
// the deletion and tell the user to cancel from the Polar receipt/manage
// link instead — deleting the account while billing continues is the exact
// bug this fixes. Success answers 200
// { ok:true, polarCancelled:'end-of-period'|'already-cancelled'|'none' }.
async function handleAuthDeleteAccount(req, res) {
  const header = String(req.headers['authorization'] || '');
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const email = verifyAuthToken(token);
  if (!email) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
  const at = new Date().toISOString();
  const polar = await polarCancelAtPeriodEnd(email);
  if (polar.outcome === 'failed') {
    console.error('account deletion blocked: Polar cancel failed for ' + email + ': ' + (polar.reason || 'unknown'));
    return jsonRes(res, 502, { ok: false, error: 'polar_cancel_failed' });
  }
  // P1 §15: a deleted account's stored QuickBooks/Square OAuth tokens
  // must go with it (the P0 delete left them behind). Best-effort —
  // a failure here never blocks the deletion; it is logged and noted
  // in the team email so it can be cleaned up by hand.
  let qbTokensDeleted = 0;
  let sqTokensDeleted = 0;
  try {
    if (typeof quickbooksHandler !== 'undefined' && quickbooksHandler && typeof quickbooksHandler.deleteTokensForEmail === 'function') {
      qbTokensDeleted = await quickbooksHandler.deleteTokensForEmail(email);
    }
  } catch (e) {
    console.error('account deletion: QuickBooks token cleanup failed for ' + email + ': ' + e.message);
  }
  try {
    if (typeof squareHandler !== 'undefined' && squareHandler && typeof squareHandler.deleteTokensForEmail === 'function') {
      sqTokensDeleted = await squareHandler.deleteTokensForEmail(email);
    }
  } catch (e) {
    console.error('account deletion: Square token cleanup failed for ' + email + ': ' + e.message);
  }
  const polarNote = polar.outcome === 'end-of-period'
    ? 'Polar subscription(s) ' + polar.subscriptionIds.join(', ') + ' set to cancel at the end of the current billing period — no further charges.'
    : polar.outcome === 'already-cancelled'
      ? 'Polar subscription(s) ' + polar.subscriptionIds.join(', ') + ' were already set to cancel at the end of the current billing period.'
      : 'No live Polar subscription found for this email.';
  fs.appendFile(
    path.join(__dirname, 'pro-customers.jsonl'),
    JSON.stringify({ at, email, removed: true, reason: 'account-deletion' }) + '\n',
    () => {}
  );
  // Postgres is the primary store now (survives redeploys); the jsonl
  // append above stays as the backup.
  await insertProRow({ at, email, removed: true, reason: 'account-deletion' });
  fs.appendFile(
    path.join(__dirname, 'account-deletions.jsonl'),
    JSON.stringify({ at, email, polarCancelled: polar.outcome, polarSubscriptionIds: polar.subscriptionIds, qbTokensDeleted, sqTokensDeleted }) + '\n',
    () => {}
  );
  otpStore.delete(email);
  otpLastSentAt.delete(email);
  polarPlanCache.delete(email);
  const text = [
    'Wrenqo account deleted from the app',
    '',
    'Email: ' + email,
    'Deleted: ' + at,
    '',
    'Pro access for this email has been removed on the server and the',
    'deletion logged.',
    polarNote,
    'QuickBooks tokens removed: ' + qbTokensDeleted +
      '; Square tokens removed: ' + sqTokensDeleted + '.',
  ].join('\n');
  let sent = await sendViaResend(TRIAL_TO, 'Wrenqo account deleted: ' + email, text);
  if (!sent) sent = await sendMailSmtp(TRIAL_TO, 'Wrenqo account deleted: ' + email, text);
  if (!sent) console.error('account deletion team mail failed');
  return jsonRes(res, 200, { ok: true, polarCancelled: polar.outcome });
}

// ------------------------------------------------------------ cloud sync
// Postgres-backed team sync (module: ./sync.js; design notes live in
// the wrenqo-sync folder). Entirely optional and fail-safe: with no
// DATABASE_URL the server behaves exactly as before — the sync/team
// paths still answer, 401 for a bad token and 503 'sync unavailable'
// for a good one, so the app can honestly say sync is not set up yet.
// A database that is unreachable at request time degrades sync to 503
// the same way and never affects the site or the other API routes.

// The schema (the same statements as wrenqo-sync/schema.sql) is applied
// lazily: the first sync call runs it once per process through the
// schema-first pool wrapper below, so deploys need no manual SQL step.
// Every statement is IF NOT EXISTS, so re-running is harmless. A failed
// attempt is forgotten, so the next sync call retries.
const SYNC_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS businesses (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_email TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS members (
  business_id UUID NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
  email       TEXT NOT NULL,
  role        TEXT NOT NULL CHECK (role IN ('owner', 'dispatcher', 'technician')),
  joined_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, email)
);
CREATE INDEX IF NOT EXISTS members_email_idx ON members (email);
CREATE UNIQUE INDEX IF NOT EXISTS members_one_owner_per_email
  ON members (email) WHERE role = 'owner';
CREATE TABLE IF NOT EXISTS sync_records (
  business_id UUID NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
  entity      TEXT NOT NULL,
  record_id   TEXT NOT NULL,
  data        JSONB,
  updated_at  TIMESTAMPTZ NOT NULL,
  deleted     BOOLEAN NOT NULL DEFAULT false,
  received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (business_id, entity, record_id)
);
CREATE INDEX IF NOT EXISTS sync_records_pull_idx
  ON sync_records (business_id, updated_at);
CREATE INDEX IF NOT EXISTS sync_records_received_idx
  ON sync_records (business_id, received_at);
CREATE TABLE IF NOT EXISTS invite_codes (
  code        TEXT PRIMARY KEY,
  business_id UUID NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
  created_by  TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at  TIMESTAMPTZ NOT NULL,
  used_by     TEXT,
  role        TEXT NOT NULL DEFAULT 'technician'
);
CREATE INDEX IF NOT EXISTS invite_codes_business_idx
  ON invite_codes (business_id, expires_at);
-- Phase C follow-up (dispatcher roles): the live tables were created
-- before the role column / dispatcher existed, so CREATE TABLE IF NOT
-- EXISTS alone never changes them. Both statements below are
-- idempotent and run on every server start (ensureSyncSchema).
ALTER TABLE invite_codes ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'technician';
DO $$
DECLARE r record;
BEGIN
  -- Widen the members role check to include dispatcher: drop any check
  -- constraint on members whose definition does not already allow it,
  -- then (re)add the widened one.
  FOR r IN
    SELECT conname FROM pg_constraint
    WHERE conrelid = 'members'::regclass AND contype = 'c'
      AND pg_get_constraintdef(oid) NOT LIKE '%dispatcher%'
  LOOP
    EXECUTE 'ALTER TABLE members DROP CONSTRAINT ' || quote_ident(r.conname);
  END LOOP;
  ALTER TABLE members DROP CONSTRAINT IF EXISTS members_role_check;
  ALTER TABLE members ADD CONSTRAINT members_role_check
    CHECK (role IN ('owner', 'dispatcher', 'technician'));
END $$;
`;
let syncSchemaPromise = null;
function ensureSyncSchema(rawPool) {
  if (!syncSchemaPromise) {
    syncSchemaPromise = rawPool.query(SYNC_SCHEMA_SQL).catch((e) => {
      syncSchemaPromise = null; // let the next sync call retry
      throw e;
    });
  }
  return syncSchemaPromise;
}
// Wraps the real pool so the schema exists before the module's first
// query or connection. If the database is unreachable the ensure step
// throws, the sync module's error handling answers 503, and nothing
// else in this server is touched.
function schemaFirstPool(rawPool) {
  return {
    query: async (...args) => {
      await ensureSyncSchema(rawPool);
      return rawPool.query(...args);
    },
    connect: async () => {
      await ensureSyncSchema(rawPool);
      return rawPool.connect();
    },
  };
}

const SYNC_ROUTES = new Set([
  'POST /api/sync/push',
  'GET /api/sync/pull',
  'POST /api/team/invite',
  'POST /api/team/join',
]);

let syncHandler = null;
if (process.env.DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    const { registerSyncRoutes } = require('./sync.js');
    const rawSyncPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 10000,
    });
    // An idle-client error must never crash the site process.
    rawSyncPool.on('error', (e) => console.error('sync pool idle error', e.message));
    // verifyAuthToken is this server's real verifier (defined above):
    // sync requests authenticate with the same OTP sign-in tokens.
    syncHandler = registerSyncRoutes({ pool: schemaFirstPool(rawSyncPool), verifyAuthToken });
    console.log('Wrenqo cloud sync enabled');
  } catch (e) {
    console.error('cloud sync disabled (init failed):', e.message);
    syncHandler = null;
  }
}

// Sync paths when sync is not configured: same auth discipline as the
// real routes (401 first), then an honest 503.
function handleSyncUnavailable(req, res) {
  const header = String(req.headers['authorization'] || '');
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!verifyAuthToken(token)) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
  return jsonRes(res, 503, { ok: false, error: 'sync unavailable' });
}

// ------------------------------------------------------ customer booking
// Customer self-booking (module: ./booking.js). The app generates a
// per-shop code and registers it (POST /api/book/register); customers
// book on the public page at /book/<code>; requests land in Postgres
// (booking_shops / booking_requests), email the shop, and the app
// fetches them via GET /api/book?shop=<code>. Fail-safe, mirroring
// sync: with no DATABASE_URL (or an unreachable database) the booking
// paths answer with the app's "not set up yet" signals — 404 for the
// request list and the public page, 503 for writes — and nothing else
// in this server changes. The module is loaded even without a database
// so those paths get booking's friendly answers instead of the generic
// site 404.
let bookingModule = null;
try {
  bookingModule = require('./booking.js');
} catch (e) {
  console.error('booking module failed to load:', e.message);
}
let bookingHandler = null;
if (bookingModule && process.env.DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    const rawBookingPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 10000,
    });
    // An idle-client error must never crash the site process.
    rawBookingPool.on('error', (e) => console.error('booking pool idle error', e.message));
    // sendMail adapter over this server's Resend-first / SMTP-fallback pair.
    const sendMail = async ({ to, subject, text }) => {
      let sent = await sendViaResend(to, subject, text);
      if (!sent) sent = await sendMailSmtp(to, subject, text);
      return sent;
    };
    bookingHandler = bookingModule.registerBookingRoutes({ pool: rawBookingPool, sendMail });
    console.log('Wrenqo booking enabled');
  } catch (e) {
    console.error('booking disabled (init failed):', e.message);
    bookingHandler = null;
  }
}

// ------------------------------------------------- portal + dashboard
// Customer portal (/portal/<code>) + owner web dashboard (/dashboard),
// module ./portal.js — read-only views over the cloud-sync records.
// Fail-safe like booking: no DATABASE_URL -> API 503 / friendly page.
let portalModule = null;
try {
  portalModule = require('./portal.js');
} catch (e) {
  console.error('portal module failed to load:', e.message);
}
let portalHandler = null;
if (portalModule && process.env.DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    const rawPortalPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 10000,
    });
    rawPortalPool.on('error', (e) => console.error('portal pool idle error', e.message));
    // Phase J1: the portal's "email me my link" path needs the same
    // Resend-first / SMTP-fallback sender the booking module uses —
    // defined here (same 3-line adapter) so the portal module can
    // stay fail-safe without it when mail is not configured.
    const sendPortalMail = async ({ to, subject, text }) => {
      let sent = await sendViaResend(to, subject, text);
      if (!sent) sent = await sendMailSmtp(to, subject, text);
      return sent;
    };
    portalHandler = portalModule.registerPortalRoutes({
      pool: rawPortalPool,
      verifyAuthToken,
      sendMail: sendPortalMail,
    });
    console.log('Wrenqo portal + dashboard enabled');
  } catch (e) {
    console.error('portal disabled (init failed):', e.message);
    portalHandler = null;
  }
}

// ------------------------------------------------------- media + quickbooks + square
// Media upload/download (module ./media.js), QuickBooks OAuth
// scaffolding (module ./quickbooks.js) and Square OAuth scaffolding
// (module ./square.js). Same fail-safe shape as
// booking/portal: the modules load even without a database (media
// falls back to a JSONL metadata file, QuickBooks and Square answer
// {connected:false} / 503 'not configured'), a load failure only
// disables that module, and dispatch happens before the PAGE_PATHS
// 404 fallback below. Media works without a database; QuickBooks
// connect/callback need DATABASE_URL (token storage) plus the QB_*
// env vars (see QB_SETUP.md), and Square connect/callback need
// DATABASE_URL plus the SQUARE_* env vars (see SQUARE_SETUP.md).
let mediaModule = null;
try {
  mediaModule = require('./media.js');
} catch (e) {
  console.error('media module failed to load:', e.message);
}
let mediaHandler = null;
if (mediaModule) {
  try {
    let rawMediaPool = null;
    if (process.env.DATABASE_URL) {
      const { Pool } = require('pg');
      rawMediaPool = new Pool({
        connectionString: process.env.DATABASE_URL,
        connectionTimeoutMillis: 10000,
      });
      rawMediaPool.on('error', (e) => console.error('media pool idle error', e.message));
    }
    mediaHandler = mediaModule.registerMediaRoutes({ pool: rawMediaPool, verifyAuthToken });
    console.log('Wrenqo media enabled');
  } catch (e) {
    console.error('media disabled (init failed):', e.message);
    mediaHandler = null;
  }
}
let quickbooksModule = null;
try {
  quickbooksModule = require('./quickbooks.js');
} catch (e) {
  console.error('quickbooks module failed to load:', e.message);
}
let quickbooksHandler = null;
if (quickbooksModule) {
  try {
    let rawQbPool = null;
    if (process.env.DATABASE_URL) {
      const { Pool } = require('pg');
      rawQbPool = new Pool({
        connectionString: process.env.DATABASE_URL,
        connectionTimeoutMillis: 10000,
      });
      rawQbPool.on('error', (e) => console.error('quickbooks pool idle error', e.message));
    }
    quickbooksHandler = quickbooksModule.registerQuickBooksRoutes({
      pool: rawQbPool,
      verifyAuthToken,
      authKey: authKey(),
    });
    console.log('Wrenqo QuickBooks scaffolding enabled');
  } catch (e) {
    console.error('quickbooks disabled (init failed):', e.message);
    quickbooksHandler = null;
  }
}
let squareModule = null;
try {
  squareModule = require('./square.js');
} catch (e) {
  console.error('square module failed to load:', e.message);
}
let squareHandler = null;
if (squareModule) {
  try {
    let rawSqPool = null;
    if (process.env.DATABASE_URL) {
      const { Pool } = require('pg');
      rawSqPool = new Pool({
        connectionString: process.env.DATABASE_URL,
        connectionTimeoutMillis: 10000,
      });
      rawSqPool.on('error', (e) => console.error('square pool idle error', e.message));
    }
    squareHandler = squareModule.registerSquareRoutes({
      pool: rawSqPool,
      verifyAuthToken,
      authKey: authKey(),
    });
    console.log('Wrenqo Square scaffolding enabled');
  } catch (e) {
    console.error('square disabled (init failed):', e.message);
    squareHandler = null;
  }
}

// ------------------------------------------------------- customer comms (D1)
// Automated customer emails (module ./comms.js): booking confirmation
// (via booking.js), job reminders, on-my-way, job completed, invoice
// sent, payment received, overdue reminder. Resend-first via the same
// sendMail adapter as booking. Needs DATABASE_URL (dedupe + toggles +
// send log live in Postgres); without it the comms paths answer 401 /
// 503 and the app's triggers stay silent.
let commsModule = null;
try {
  commsModule = require('./comms.js');
} catch (e) {
  console.error('comms module failed to load:', e.message);
}
let commsHandler = null;
if (commsModule && process.env.DATABASE_URL) {
  try {
    const { Pool } = require('pg');
    const rawCommsPool = new Pool({
      connectionString: process.env.DATABASE_URL,
      connectionTimeoutMillis: 10000,
    });
    rawCommsPool.on('error', (e) => console.error('comms pool idle error', e.message));
    // sendMail adapter over this server's Resend-first / SMTP-fallback pair.
    const sendMail = async ({ to, subject, text }) => {
      let sent = await sendViaResend(to, subject, text);
      if (!sent) sent = await sendMailSmtp(to, subject, text);
      return sent;
    };
    commsHandler = commsModule.registerCommsRoutes({
      pool: rawCommsPool,
      verifyAuthToken,
      sendMail,
    });
    console.log('Wrenqo customer comms enabled');
    // Booking confirmations go through comms (owner toggle + one
    // email per booking) instead of booking.js's inline send; if
    // comms is unavailable the inline send stays as the fallback.
    if (bookingModule && typeof bookingModule.setNotifyBookingAccepted === 'function') {
      bookingModule.setNotifyBookingAccepted((booking) =>
        commsModule.sendBookingConfirmation(rawCommsPool, sendMail, booking));
    }
  } catch (e) {
    console.error('comms disabled (init failed):', e.message);
    commsHandler = null;
  }
}

// Comms paths when comms is not configured: same auth discipline as
// the real routes (401 first), then an honest 503.
function handleCommsUnavailable(req, res) {
  const header = String(req.headers['authorization'] || '');
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!verifyAuthToken(token)) return jsonRes(res, 401, { ok: false, error: 'invalid token' });
  return jsonRes(res, 503, { ok: false, error: 'comms unavailable' });
}

const server = http.createServer(async (req, res) => {
  const urlPath = decodeURIComponent(req.url.split('?')[0]);
  // Cloud sync dispatch comes FIRST: the PAGE_PATHS check below 404s
  // unknown GET paths and would swallow GET /api/sync/pull.
  if (SYNC_ROUTES.has(req.method + ' ' + urlPath)) {
    if (!syncHandler) return handleSyncUnavailable(req, res);
    try {
      if (await syncHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('sync dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'sync unavailable' });
      return;
    }
  }
  // Customer booking dispatch: /api/book* and /book/<code> are dynamic
  // paths the PAGE_PATHS check below would 404, so they are handled
  // here, before every static route.
  if (bookingModule && bookingModule.isBookingRoute(req.method, urlPath)) {
    if (!bookingHandler) { bookingModule.handleBookingUnavailable(req, res, urlPath); return; }
    try {
      if (await bookingHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('booking dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'booking unavailable' });
      return;
    }
  }
  // Portal + dashboard dispatch: dynamic paths, before the static
  // PAGE_PATHS check (which would 404 /portal/<code> and /dashboard).
  if (portalModule && portalModule.isPortalRoute(req.method, urlPath)) {
    if (!portalHandler) { portalModule.handlePortalUnavailable(req, res, urlPath); return; }
    try {
      if (await portalHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('portal dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'portal unavailable' });
      return;
    }
  }
  // Media upload/download dispatch: dynamic paths, before the static
  // PAGE_PATHS check (which would 404 /api/media/<id>).
  if (mediaModule && mediaModule.isMediaRoute(req.method, urlPath)) {
    if (!mediaHandler) { mediaModule.handleMediaUnavailable(req, res, urlPath); return; }
    try {
      if (await mediaHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('media dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'media unavailable' });
      return;
    }
  }
  // QuickBooks OAuth scaffolding dispatch: /api/quickbooks/*, before
  // the static PAGE_PATHS check (which would 404 the callback URL
  // Intuit redirects to).
  if (quickbooksModule && quickbooksModule.isQuickBooksRoute(req.method, urlPath)) {
    if (!quickbooksHandler) { quickbooksModule.handleQuickBooksUnavailable(req, res, urlPath); return; }
    try {
      if (await quickbooksHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('quickbooks dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'quickbooks unavailable' });
      return;
    }
  }
  // Square OAuth scaffolding dispatch: /api/square/*, before the
  // static PAGE_PATHS check (which would 404 the callback URL Square
  // redirects to).
  if (squareModule && squareModule.isSquareRoute(req.method, urlPath)) {
    if (!squareHandler) { squareModule.handleSquareUnavailable(req, res, urlPath); return; }
    try {
      if (await squareHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('square dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'square unavailable' });
      return;
    }
  }
  // Customer comms dispatch: /api/comms/*, before the static
  // PAGE_PATHS check (which would 404 the POST paths).
  if (commsModule && commsModule.isCommsRoute(req.method, urlPath)) {
    if (!commsHandler) { handleCommsUnavailable(req, res); return; }
    try {
      if (await commsHandler(req, res, urlPath)) return;
    } catch (e) {
      console.error('comms dispatch error', e);
      if (!res.headersSent) return jsonRes(res, 503, { ok: false, error: 'comms unavailable' });
      return;
    }
  }
  if (req.method === 'POST' && urlPath === '/api/trial') return handleTrial(req, res);
  if (req.method === 'POST' && urlPath === '/api/feedback') return handleFeedback(req, res);
  if (req.method === 'POST' && urlPath === '/api/paddle/webhook') return handlePaddleWebhook(req, res);
  if (req.method === 'POST' && urlPath === '/api/polar/webhook') return handlePolarWebhook(req, res);
  if (req.method === 'POST' && urlPath === '/api/auth/request-otp') return handleAuthRequestOtp(req, res);
  if (req.method === 'POST' && urlPath === '/api/auth/verify-otp') return handleAuthVerifyOtp(req, res);
  if (req.method === 'GET' && urlPath === '/api/auth/status') return handleAuthStatus(req, res);
  if (req.method === 'POST' && urlPath === '/api/auth/delete-account') return handleAuthDeleteAccount(req, res);
  // 301: blog slug renamed 2026-11-19 (Paddle-appeal wording cleanup).
  if (req.method === 'GET' && urlPath === '/blog/get-paid-same-day-invoicing') {
    res.writeHead(301, { Location: '/blog/same-day-invoicing' });
    return res.end();
  }
  // 301: /pricing was never a real route — the pricing page lives at
  // /field-service-software-pricing (HOLE #1, fixed 4 Dec 2026).
  if (req.method === 'GET' && urlPath === '/pricing') {
    res.writeHead(301, { Location: '/field-service-software-pricing' });
    return res.end();
  }
  // 301: keyword-exact slug renames 2026-12-19 (primary keyword in URL).
  const SLUG_REDIRECTS = {
    '/hvac-scheduling-app': '/hvac-software',
    '/plumbing-scheduling-software': '/plumbing-software',
    '/handyman-business-software': '/handyman-software',
    '/work-order-app': '/work-order-software',
  };
  if (req.method === 'GET' && SLUG_REDIRECTS[urlPath]) {
    res.writeHead(301, { Location: SLUG_REDIRECTS[urlPath] });
    return res.end();
  }
  if (req.method === 'GET' && urlPath !== '/sitemap.xml' && urlPath !== '/robots.txt' && urlPath !== '/llms.txt' && !STATIC_FILES.has(urlPath) && !PAGE_PATHS.has(urlPath) && !/^\/guide-images\/[A-Za-z0-9_-]+\.png$/.test(urlPath)) {
    res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end('<!doctype html><html><head><title>Page not found — Wrenqo</title><meta name="robots" content="noindex, follow"></head><body><h1>Page not found</h1><p>Sorry, this page does not exist. <a href="/">Go to the Wrenqo home page</a>.</p></body></html>');
  }
  let file = path.join(__dirname, 'index.html');
  if (urlPath === '/sitemap.xml' || urlPath === '/robots.txt' || urlPath === '/llms.txt' || STATIC_FILES.has(urlPath) || /^\/guide-images\/[A-Za-z0-9_-]+\.png$/.test(urlPath)) {
    file = path.join(__dirname, urlPath);
  }
  if (file === path.join(__dirname, 'index.html')) {
    try {
      const idx = getIndex();
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(injectPageMeta(idx.html, urlPath, idx.metaByPath));
    } catch (e) {
      console.error('index serve failed, falling back to file read', e);
    }
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      return res.end('Not found');
    }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' });
    res.end(data);
  });
});

server.listen(PORT, () => console.log('Wrenqo site running on port ' + PORT));
