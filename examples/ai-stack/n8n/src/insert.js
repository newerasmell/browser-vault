// SQL that stores each chunk with its embedding (bge-m3: 1024 numbers).
const out = [];
const items = $input.all();
for (let i = 0; i < items.length; i++) {
  const c = $('Chunks').itemMatching(i).json;
  const d = items[i].json.data;
  const emb = Array.isArray(d) && d[0] ? d[0].embedding : null;
  if (!Array.isArray(emb) || emb.length !== 1024) {
    throw new Error(`${c.document_id}/${c.ordinal}: expected a 1024-number embedding`);
  }
  const vec = '[' + emb.map(Number).join(',') + ']';
  out.push({ json: { sql: `INSERT INTO chunks (document_id, ordinal, content, embedding) VALUES (${Number(c.document_id)}, ${Number(c.ordinal)}, ${q(c.content)}, '${vec}')` } });
}
return out;
