// Verifies a JWT signature WITHOUT the jsonwebtoken library - only Node's built-in crypto.
// Run: node scripts/verify-by-hand.js
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const SECRET = 'my-secret';
const token = jwt.sign({ username: 'nir', role: 'user' }, SECRET, { expiresIn: '15m' });

function verifyByHand(token, secret) {
  const [header, payload, signature] = token.split('.');

  // 1) take the first two parts exactly as they arrived, joined with a dot
  const signedPart = `${header}.${payload}`;

  // 2) compute HMAC-SHA256 over them with the secret (this is the whole "magic")
  const expected = crypto.createHmac('sha256', secret).update(signedPart).digest('base64url');

  // 3) compare with the signature that came in the token
  if (expected !== signature) return { ok: false, why: 'signature mismatch' };

  // 4) signature OK -> now read the payload and check exp against OUR clock
  const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
  if (data.exp < Date.now() / 1000) return { ok: false, why: 'expired' };
  return { ok: true, data };
}

console.log('signature in token :', token.split('.')[2]);
console.log('computed by hand   :', crypto.createHmac('sha256', SECRET).update(token.split('.').slice(0, 2).join('.')).digest('base64url'));
console.log('\nreal token, right secret ->', verifyByHand(token, SECRET));
console.log('real token, wrong secret ->', verifyByHand(token, 'wrong'));

const [h, p, s] = token.split('.');
const evil = Buffer.from(JSON.stringify({ username: 'nir', role: 'admin', exp: 9999999999 })).toString('base64url');
console.log('edited payload           ->', verifyByHand(`${h}.${evil}.${s}`, SECRET));
