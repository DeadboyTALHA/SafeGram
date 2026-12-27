'use strict';
 
let nodemailerTransport = null;
 
function getTransport() {
  if (nodemailerTransport) return nodemailerTransport;
  if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASS) {
    return null;
  }
  const nodemailer = require('nodemailer');
  nodemailerTransport = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 587),
    secure: Number(process.env.SMTP_PORT) === 465,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS },
  });
  return nodemailerTransport;
}
 
/**
 * Sends a login code to toEmail. Returns { delivered: boolean } --
 * delivered is false whenever SMTP isn't configured, or the send
 * itself fails, in which case the code is still printed to the server
 * console so the login can proceed without a real mailbox.
 */
async function sendLoginCode(toEmail, code) {
  console.log(`[email-otp] Login code for ${toEmail}: ${code} (valid 5 minutes)`);
 
  const transport = getTransport();
  if (!transport) {
    console.log('[email-otp] SMTP is not configured (see .env.example) -- code was only logged above, not emailed.');
    return { delivered: false };
  }
 
  try {
    await transport.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to: toEmail,
      subject: 'Your SafeGram login code',
      text: `Your login code is ${code}. It is valid for 5 minutes. If you did not try to log in, you can ignore this email.`,
    });
    return { delivered: true };
  } catch (err) {
    console.log('[email-otp] Sending failed, code was only logged above:', err.message);
    return { delivered: false };
  }
}
 
module.exports = { sendLoginCode };