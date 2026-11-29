/**
 * Delivers the login OTP on WhatsApp through Meta's WhatsApp Business Cloud API
 * (an approved *Authentication* message template).
 *
 * Required env vars:
 *   WHATSAPP_TOKEN            permanent access token of a System User (Meta Business Settings)
 *   WHATSAPP_PHONE_NUMBER_ID  the "Phone number ID" shown in WhatsApp > API Setup
 *   WHATSAPP_TEMPLATE_NAME    name of your approved authentication template (e.g. brokeo_login_otp)
 *   WHATSAPP_TEMPLATE_LANG    language code the template was approved in (default en_US)
 *
 * Local testing only: set OTP_CHANNEL=console to print the OTP in the server log instead of sending it.
 * This is ignored in production (NODE_ENV=production or on Vercel), where OTPs always go through WhatsApp.
 */
const GRAPH = 'https://graph.facebook.com/v21.0';
const PROD = process.env.NODE_ENV === 'production' || !!process.env.VERCEL;

export const otpChannel = () => (!PROD && (process.env.OTP_CHANNEL || '').toLowerCase() === 'console' ? 'console' : 'whatsapp');

export async function sendOtp(phone, code) {
  if (otpChannel() === 'console') return console.log(`[otp -> whatsapp +91${phone}] ${code}`);
  return viaWhatsApp(phone, code);
}

async function viaWhatsApp(phone, code) {
  const { WHATSAPP_TOKEN: token, WHATSAPP_PHONE_NUMBER_ID: id, WHATSAPP_TEMPLATE_NAME: name } = process.env;
  const lang = process.env.WHATSAPP_TEMPLATE_LANG || 'en_US';
  if (!token || !id || !name) throw new Error('WhatsApp is not set up: WHATSAPP_TOKEN / WHATSAPP_PHONE_NUMBER_ID / WHATSAPP_TEMPLATE_NAME are not all set');
  const res = await fetch(`${GRAPH}/${id}/messages`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      messaging_product: 'whatsapp', to: `91${phone}`, type: 'template',
      template: { name, language: { code: lang }, components: [
        { type: 'body', parameters: [{ type: 'text', text: code }] },
        // Authentication templates with a "Copy code" button need the code again here
        { type: 'button', sub_type: 'url', index: '0', parameters: [{ type: 'text', text: code }] }
      ] }
    })
  });
  if (!res.ok) throw new Error('WhatsApp API error ' + res.status + ' ' + (await res.text()).slice(0, 400));
}
