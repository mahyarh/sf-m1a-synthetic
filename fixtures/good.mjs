import { TextDecoder } from 'node:util';
try {
  const chunks = []; let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length; if (size > 4096) throw Error(); chunks.push(chunk);
  }
  const x = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  if (x === null || typeof x !== 'object' || Array.isArray(x) ||
      Object.keys(x).length !== 3 || !['id','priority','title'].every(k => Object.hasOwn(x,k)) ||
      typeof x.id !== 'string' || x.id.length !== 5 || !/^W-[0-9]{3}$/.test(x.id) ||
      typeof x.title !== 'string' || x.title.length < 1 || x.title.length > 80 || /[^\x20-\x7e]/.test(x.title) ||
      !Number.isInteger(x.priority) || x.priority < 1 || x.priority > 3) throw Error();
  process.stdout.write(JSON.stringify({id:x.id,title:x.title,priority:x.priority})+'\n');
} catch { process.stderr.write('INVALID_WORK_ORDER\n'); process.exitCode = 2; }
