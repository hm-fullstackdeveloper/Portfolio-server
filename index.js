
import express from 'express';
import cors from 'cors';
import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';
import { Resend } from 'resend';
import { createHash, randomUUID } from 'node:crypto';

dotenv.config();

const app = express();
const port = process.env.PORT || 8000;
const uri = process.env.MONGODB_URI;

// Behind Render/Railway/VPS proxies so `req.ip` reflects the real client.
app.set('trust proxy', 1);

if (!uri) {
  throw new Error('MONGODB_URI is missing from .env file');
}

const client = new MongoClient(uri);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('Successfully connected to MongoDB!');

    return client;
  } catch (err) {
    console.error('MongoDB connection failed:', err);
    throw err;
  }
}

// Middleware
// Allow the portfolio client to call the API. Set CLIENT_ORIGIN in .env to
// restrict access to a single origin (e.g. https://your-domain.com).
app.use(cors(process.env.CLIENT_ORIGIN ? { origin: process.env.CLIENT_ORIGIN } : undefined));
app.use(express.json({ limit: '10kb' }));

// Home Route
app.get('/', (req, res) => {
  res.send('Tariqul Portfolio Server is Running!');
});

// API Route
app.get('/api', (req, res) => {
  res.send('Hello from the API!');
});

// ---- Contact API ----------------------------------------------------------

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

// Notification settings (server-only secrets — never sent to the client).
const CONTACT_NOTIFICATION_EMAIL =
  process.env.CONTACT_NOTIFICATION_EMAIL || 'hmtarek004@gmail.com';
// Sender identity. `CONTACT_FROM_EMAIL` is the primary name (already present
// in .env); `RESEND_FROM_EMAIL` is accepted as an alias.
const CONTACT_FROM_EMAIL = process.env.CONTACT_FROM_EMAIL || process.env.RESEND_FROM_EMAIL;
const NOTIFY_TIMEOUT_MS = 5000;

/**
 * Resend client. When the API key or sender is not configured yet, email
 * notifications are skipped with a warning and submissions still succeed.
 */
const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;

if (!resend || !CONTACT_FROM_EMAIL) {
  console.warn(
    '[CONTACT API] Email notification disabled: RESEND_API_KEY or CONTACT_FROM_EMAIL is not set.',
  );
}

/** Basic per-IP spam protection (in-memory — suits a single long-running process). */
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const RATE_LIMIT_MAX = 5;
const rateBuckets = new Map();

/** Suppresses duplicate inserts/notifications for identical rapid resubmits. */
const DUPLICATE_WINDOW_MS = 60 * 1000;
const recentSubmissions = new Map();

/**
 * Validates the contact form payload. Returns an error message for the
 * first problem found, or null when the payload is valid.
 */
function validateContact(body) {
  const { name, email, subject, message } = body ?? {};

  if (
    typeof name !== 'string' ||
    typeof email !== 'string' ||
    typeof subject !== 'string' ||
    typeof message !== 'string'
  ) {
    return 'Name, email, subject and message are required.';
  }

  if (!name.trim() || !email.trim() || !subject.trim() || !message.trim()) {
    return 'Name, email, subject and message are required.';
  }
  if (name.trim().length > 100) return 'Name must be 100 characters or fewer.';
  if (!EMAIL_PATTERN.test(email.trim())) return 'Please enter a valid email address.';
  if (email.trim().length > 254) return 'Email address is too long.';
  if (subject.trim().length > 150) return 'Subject must be 150 characters or fewer.';
  if (message.trim().length < 10) return 'Message must be at least 10 characters long.';
  if (message.trim().length > 2000) return 'Message must be 2000 characters or fewer.';

  return null;
}

/** Strips every control character from single-line fields (name, subject). */
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/g;
/** Keeps newlines/tabs in the message but drops every other control character. */
const MESSAGE_CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

/**
 * Normalizes and sanitizes the payload before it is validated, stored and
 * rendered into the notification email. Returns clean string values or null
 * when the payload is malformed.
 */
function sanitizeContact(body) {
  if (!body || typeof body !== 'object') return null;

  const { name, email, subject, message } = body;
  if (
    typeof name !== 'string' ||
    typeof email !== 'string' ||
    typeof subject !== 'string' ||
    typeof message !== 'string'
  ) {
    return null;
  }

  const cleanEmail = email.replace(CONTROL_CHARS, '').trim();
  const atIndex = cleanEmail.lastIndexOf('@');

  return {
    name: name.replace(CONTROL_CHARS, '').trim(),
    // Lower-case only the domain part — local parts can be case-sensitive.
    email:
      atIndex === -1
        ? cleanEmail
        : cleanEmail.slice(0, atIndex) + cleanEmail.slice(atIndex).toLowerCase(),
    subject: subject.replace(CONTROL_CHARS, '').trim(),
    message: message.replace(/\r\n/g, '\n').replace(MESSAGE_CONTROL_CHARS, '').trim(),
  };
}

/** Returns true when this IP has exhausted its submission budget. */
function isRateLimited(ip) {
  const now = Date.now();

  if (rateBuckets.size > 1000) {
    for (const [key, entry] of rateBuckets) {
      if (entry.resetAt <= now) rateBuckets.delete(key);
    }
  }

  const bucket = rateBuckets.get(ip);
  if (!bucket || bucket.resetAt <= now) {
    rateBuckets.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return false;
  }

  bucket.count += 1;
  return bucket.count > RATE_LIMIT_MAX;
}

function submissionFingerprint(values) {
  return createHash('sha256')
    .update(`${values.email}\n${values.subject}\n${values.message}`)
    .digest('hex');
}

function isRecentDuplicate(fingerprint) {
  const expiresAt = recentSubmissions.get(fingerprint);
  return expiresAt !== undefined && expiresAt > Date.now();
}

function rememberSubmission(fingerprint) {
  const now = Date.now();
  for (const [key, expiresAt] of recentSubmissions) {
    if (expiresAt <= now) recentSubmissions.delete(key);
  }
  recentSubmissions.set(fingerprint, now + DUPLICATE_WINDOW_MS);
}

/** Escapes visitor-provided content so it can never inject HTML/JS. */
function escapeHtml(value) {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatSubmittedAt(date) {
  return (
    new Intl.DateTimeFormat('en-GB', {
      dateStyle: 'medium',
      timeStyle: 'short',
      timeZone: 'UTC',
    }).format(date) + ' UTC'
  );
}

/** Mobile-friendly HTML notification (all visitor content is escaped). */
function buildNotificationHtml(values, submittedAt) {
  const name = escapeHtml(values.name);
  const email = escapeHtml(values.email);
  const subject = escapeHtml(values.subject);
  const message = escapeHtml(values.message).replace(/\n/g, '<br>');
  const time = escapeHtml(formatSubmittedAt(submittedAt));

  return `<!doctype html>
<html lang="en">
  <body style="margin:0;padding:0;background:#f4f4f7;font-family:Arial,Helvetica,sans-serif;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f4f7;padding:24px 12px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:600px;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e4e4e7;">
            <tr>
              <td style="background:#18181b;padding:20px 24px;">
                <h1 style="margin:0;color:#ffffff;font-size:20px;line-height:1.4;">New Portfolio Contact Message</h1>
                <p style="margin:6px 0 0;color:#a1a1aa;font-size:13px;">Tariqul Portfolio &mdash; contact form submission</p>
              </td>
            </tr>
            <tr>
              <td style="padding:24px;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:14px;color:#27272a;">
                  <tr>
                    <td style="padding:8px 0;width:110px;color:#71717a;vertical-align:top;">Name</td>
                    <td style="padding:8px 0;font-weight:bold;">${name}</td>
                  </tr>
                  <tr>
                    <td style="padding:8px 0;color:#71717a;vertical-align:top;">Email</td>
                    <td style="padding:8px 0;"><a href="mailto:${email}" style="color:#2563eb;text-decoration:none;">${email}</a></td>
                  </tr>
                  <tr>
                    <td style="padding:8px 0;color:#71717a;vertical-align:top;">Subject</td>
                    <td style="padding:8px 0;">${subject}</td>
                  </tr>
                  <tr>
                    <td style="padding:8px 0;color:#71717a;vertical-align:top;">Submitted</td>
                    <td style="padding:8px 0;">${time}</td>
                  </tr>
                </table>
                <p style="margin:20px 0 8px;font-size:13px;font-weight:bold;color:#71717a;text-transform:uppercase;letter-spacing:0.05em;">Message</p>
                <div style="background:#f4f4f5;border:1px solid #e4e4e7;border-radius:8px;padding:16px;font-size:14px;line-height:1.6;color:#27272a;white-space:normal;word-break:break-word;">
                  ${message}
                </div>
                <p style="margin:20px 0 0;font-size:13px;color:#71717a;">
                  Reply to this email to answer <strong>${name}</strong> directly &mdash; the visitor address is already set as Reply-To.
                </p>
              </td>
            </tr>
            <tr>
              <td style="background:#fafafa;border-top:1px solid #e4e4e7;padding:16px 24px;font-size:12px;color:#a1a1aa;">
                Sent automatically by the <strong>Tariqul Portfolio</strong> website contact form.
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`;
}

/** Plain-text fallback for the notification email. */
function buildNotificationText(values, submittedAt) {
  return [
    'New Portfolio Contact Message - Tariqul Portfolio',
    '',
    `Name: ${values.name}`,
    `Email: ${values.email}`,
    `Subject: ${values.subject}`,
    `Submitted: ${formatSubmittedAt(submittedAt)}`,
    '',
    'Message:',
    values.message,
    '',
    '---',
    'Sent automatically by the Tariqul Portfolio website contact form.',
    'Reply to this email to respond to the visitor directly.',
  ].join('\n');
}

/**
 * Sends the notification email. Never throws: delivery problems are logged
 * server-side so a saved message is never reported as failed.
 *
 * @returns {'sent'|'failed'|'skipped'} delivery outcome for the response
 *   and the document's `deliveryStatus` field.
 */
async function sendContactNotification(requestId, insertedId, values) {
  if (!resend) {
    console.warn(
      `[CONTACT API] Email notification skipped request=${requestId} reason=resend_not_configured`,
    );
    return 'skipped';
  }
  if (!CONTACT_FROM_EMAIL) {
    console.warn(
      `[CONTACT API] Email notification skipped request=${requestId} reason=from_email_not_configured`,
    );
    return 'skipped';
  }

  console.log(`[CONTACT API] Email notification started request=${requestId}`);
  try {
    const submittedAt = new Date();
    const { data, error } = await resend.emails.send(
      {
        from: CONTACT_FROM_EMAIL,
        to: [CONTACT_NOTIFICATION_EMAIL],
        replyTo: values.email,
        subject: `New Portfolio Contact Message — ${values.name}`,
        html: buildNotificationHtml(values, submittedAt),
        text: buildNotificationText(values, submittedAt),
      },
      {
        idempotencyKey: `contact-notification/${insertedId}`,
        signal: AbortSignal.timeout(NOTIFY_TIMEOUT_MS),
      },
    );

    if (error) {
      console.error(
        `[CONTACT ERROR] Email delivery failed request=${requestId} name=${error.name} message=${error.message}`,
      );
      return 'failed';
    }

    console.log(
      `[CONTACT API] Email notification successful request=${requestId} id=${data?.id ?? 'unknown'}`,
    );
    return 'sent';
  } catch (err) {
    console.error(
      `[CONTACT ERROR] Email delivery failed request=${requestId} reason=${err?.name ?? 'Error'} message=${err?.message ?? 'unknown error'}`,
    );
    return 'failed';
  }
}

app.post('/api/contact', async (req, res) => {
  const requestId = randomUUID().slice(0, 8);
  console.log(`[CONTACT API] Incoming request received request=${requestId}`);

  const values = sanitizeContact(req.body);
  if (!values) {
    console.error(
      `[CONTACT ERROR] Validation failed request=${requestId} reason=malformed_payload`,
    );
    return res
      .status(400)
      .json({ success: false, error: 'Name, email, subject and message are required.' });
  }

  const validationError = validateContact(values);
  if (validationError) {
    console.error(
      `[CONTACT ERROR] Validation failed request=${requestId} reason=${validationError}`,
    );
    return res.status(400).json({ success: false, error: validationError });
  }
  console.log(`[CONTACT API] Validation passed request=${requestId}`);

  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  if (isRateLimited(ip)) {
    console.warn(`[CONTACT API] Rate limited request=${requestId} ip=${ip}`);
    return res.status(429).json({
      success: false,
      error: 'Too many requests. Please wait a few minutes and try again.',
    });
  }

  const fingerprint = submissionFingerprint(values);
  if (isRecentDuplicate(fingerprint)) {
    // The message is already stored — acknowledge without inserting again.
    console.log(`[CONTACT API] Duplicate submission suppressed request=${requestId}`);
    return res.status(201).json({ success: true, notification: 'skipped' });
  }

  let insertedId;
  try {
    const db = client.db(process.env.MONGODB_DB);
    const result = await db.collection('contacts').insertOne({
      name: values.name,
      email: values.email,
      subject: values.subject,
      message: values.message,
      createdAt: new Date(),
      // Updated after the email attempt; 'pending' means "not yet attempted".
      deliveryStatus: 'pending',
    });
    insertedId = result.insertedId;
    rememberSubmission(fingerprint);
    console.log(`[CONTACT API] MongoDB save successful request=${requestId} id=${insertedId}`);
  } catch (err) {
    // Database is the source of truth — no email, no success response.
    console.error(`[CONTACT ERROR] MongoDB save failed request=${requestId}`, err);
    return res
      .status(500)
      .json({ success: false, error: 'Could not save your message. Please try again later.' });
  }

  const notification = await sendContactNotification(requestId, insertedId, values);

  // Record the delivery outcome on the already-saved document. This is
  // best-effort: a failure here must never affect the visitor's response,
  // and it can never delete the saved message.
  try {
    const db = client.db(process.env.MONGODB_DB);
    await db
      .collection('contacts')
      .updateOne({ _id: insertedId }, { $set: { deliveryStatus: notification } });
  } catch (err) {
    console.warn(
      `[CONTACT API] Could not update delivery status request=${requestId} message=${err?.message ?? 'unknown error'}`,
    );
  }

  if (notification === 'failed') {
    // Saved message is kept — only the notification failed.
    console.warn(
      `[CONTACT API] Message saved request=${requestId} but email notification failed (deliveryStatus=failed)`,
    );
    return res.status(201).json({
      success: true,
      notification: 'failed',
      message: 'Your message was saved, but the notification email could not be sent.',
    });
  }

  return res.status(201).json({ success: true, notification });
});

// ---------------------------------------------------------------------------

// Safe error responses — malformed JSON or unexpected failures must never
// expose stack traces, file paths or other internal details to clients.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  const status = err.status || err.statusCode || 500;

  if (status >= 500) {
    console.error(`[error] path=${req.path} status=${status}`, err);
    return res
      .status(500)
      .json({ success: false, error: 'Something went wrong. Please try again later.' });
  }

  console.warn(`[error] path=${req.path} status=${status} reason=${err.type ?? err.name}`);
  return res.status(status).json({ success: false, error: 'Invalid request body.' });
});

// Exported for tests — validates sanitization/escaping without sending email.
export { validateContact, sanitizeContact, buildNotificationHtml, buildNotificationText };

// Start Server
async function startServer() {
  try {
    await connectToMongoDB();

    app.listen(port, () => {
      console.log(`Portfolio Server running on port ${port}`);
    });
  } catch (error) {
    console.error('Server startup failed:', error.message);
    process.exit(1);
  }
}

startServer();

export default app;
