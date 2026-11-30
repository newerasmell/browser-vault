// Changed documents only (the upsert returned an id): one item per chunk.
const out = [];
const items = $input.all();
for (let i = 0; i < items.length; i++) {
  const id = items[i].json.document_id;
  if (!id) continue;
  const src = $('Prepare').itemMatching(i).json;
  src.chunks.forEach((content, ordinal) => out.push({ json: { document_id: id, ordinal, content } }));
}
return out;
