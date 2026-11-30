// Remove documents whose files are gone.
const paths = $input.all().map((it) => it.json.path);
const arr = paths.length ? `ARRAY[${paths.map(q).join(', ')}]::text[]` : 'ARRAY[]::text[]';
return [{ json: { sql: `SELECT prune_documents(${arr}) AS removed` } }];
