// One item per file: path (relative to knowledge/), SHA-256, title, chunks,
// and the SQL that registers it (returns an id only if new or changed).
const ROOT = '/data/knowledge/';
const MAX = 1200;      // characters per chunk
const OVERLAP = 200;   // carried over into the next chunk

function chunk(text) {
  const paras = text.replace(/\r\n/g, '\n').split(/\n\s*\n/).map((p) => p.trim()).filter(Boolean);
  const out = [];
  let cur = '';
  for (const p of paras) {
    if (cur && cur.length + p.length + 2 > MAX) { out.push(cur); cur = cur.slice(-OVERLAP); }
    let rest = p;
    while (rest.length > MAX) {           // a paragraph longer than a chunk
      if (cur) { out.push(cur); cur = ''; }
      out.push(rest.slice(0, MAX));
      rest = rest.slice(MAX - OVERLAP);
    }
    cur = cur ? cur + '\n\n' + rest : rest;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

const files = [];
const items = $input.all();
for (let i = 0; i < items.length; i++) {
  const bin = items[i].binary && items[i].binary.data;
  if (!bin) continue;
  const buf = await this.helpers.getBinaryDataBuffer(i, 'data');
  const full = (bin.directory ? bin.directory.replace(/\/$/, '') + '/' : '') + bin.fileName;
  const path = full.startsWith(ROOT) ? full.slice(ROOT.length) : full;
  if (path === 'README.md') continue;
  const text = buf.toString('utf8');
  const chunks = chunk(text);
  if (!chunks.length) continue;
  const heading = text.match(/^#\s+(.+)$/m);
  const title = heading ? heading[1].trim() : bin.fileName;
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  files.push({
    json: {
      path, sha256, title, bytes: buf.length, chunks,
      sql: `SELECT document_id FROM upsert_document(${q(path)}, ${q(sha256)}, ${q(title)}, ${buf.length})`,
    },
    pairedItem: { item: i },
  });
}
return files;
