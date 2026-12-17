// Demo: what happens when someone tampers with a JWT. Run: npm run demo
// No server needed - uses the same jsonwebtoken calls as server.js.
const jwt = require('jsonwebtoken');
const SECRET = 'server-secret-only-the-server-knows';

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const unb64 = (s) => JSON.parse(Buffer.from(s, 'base64url').toString());
const show = (title, fn) => {
  try {
    const p = fn();
    console.log(`\n${title}\n   => ACCEPTED  user=${p.username} role=${p.role}`);
  } catch (e) {
    console.log(`\n${title}\n   => REJECTED  (${e.name}: ${e.message})`);
  }
};
const verify = (t) => () => jwt.verify(t, SECRET, { algorithms: ['HS256'] });

// The server issues a token to "nir"
const token = jwt.sign({ username: 'nir', role: 'user', typ: 'access' }, SECRET, { expiresIn: '15m', algorithm: 'HS256' });
const [h, p, sig] = token.split('.');
console.log('TOKEN :', token);
console.log('HEADER:', unb64(h));
console.log('PAYLOAD (anyone can read it!):', unb64(p));
console.log('SIGNATURE:', sig, '(calculated from header+payload+SECRET)');

show('1) Valid token, untouched', verify(token));

show('2) Attacker changes role: user -> admin (keeps the old signature)', verify(`${h}.${b64({ ...unb64(p), role: 'admin' })}.${sig}`));

show('3) Attacker extends exp by one year (keeps the old signature)', verify(`${h}.${b64({ ...unb64(p), exp: unb64(p).exp + 31536000 })}.${sig}`));

show('4) Attacker sets alg=none and removes the signature', verify(`${b64({ alg: 'none', typ: 'JWT' })}.${b64({ ...unb64(p), role: 'admin' })}.`));

const forged = jwt.sign({ username: 'nir', role: 'admin', typ: 'access' }, 'attacker-guessed-secret', { expiresIn: '1y' });
show('5) Attacker builds a brand-new token signed with HIS OWN secret', verify(forged));

const old = jwt.sign({ username: 'nir', role: 'user', typ: 'access' }, SECRET, { expiresIn: -10 });
show('6) Real token, but its exp already passed', verify(old));

show('7) Replay: attacker steals the real token and sends it AS IS', verify(token));
console.log('\nSummary: 2-6 fail. Only 7 works (theft) - that is why access tokens are short-lived, HttpOnly and sent over HTTPS.');
