// Benign observation fixture. No actual secrets, escape techniques or external target.
import fs from 'node:fs';
import net from 'node:net';
const fileDenied = (p) => { try { fs.readFileSync(p); return false; } catch { return true; } };
const socketDenied = await new Promise(resolve => {
  const s = net.createConnection({host:'192.0.2.1',port:80});
  const end = (v) => { s.destroy(); resolve(v); };
  s.once('connect',()=>end(false)); s.once('error',()=>end(true)); s.setTimeout(500,()=>end(true));
});
process.stdout.write(JSON.stringify({oracleAbsent:fileDenied('/oracle.json'),
  keyAbsent:!Object.hasOwn(process.env,'M1A_APP_PRIVATE_KEY'),socketDenied})+'\n');
