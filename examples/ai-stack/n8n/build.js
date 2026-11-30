// Builds index-knowledge.json from src/*.js: node n8n/build.js
const fs = require('fs');
const path = require('path');
const src = (f) => fs.readFileSync(path.join(__dirname, 'src', f), 'utf8');
const common = src('common.js');
const code = (f) => common + '\n' + src(f);
const pg = { postgres: { id: '', name: 'AI Postgres' } };
const query = (name, pos) => ({
  parameters: { operation: 'executeQuery', query: '={{ $json.sql }}', options: { queryBatching: 'independently' } },
  name, type: 'n8n-nodes-base.postgres', typeVersion: 2.5, position: pos, credentials: pg,
});
const codeNode = (name, file, pos) => ({
  parameters: { mode: 'runOnceForAllItems', language: 'javaScript', jsCode: code(file) },
  name, type: 'n8n-nodes-base.code', typeVersion: 2, position: pos,
});
const wf = {
  name: 'Index knowledge',
  nodes: [
    { parameters: {}, name: 'Manual', type: 'n8n-nodes-base.manualTrigger', typeVersion: 1, position: [0, 0] },
    { parameters: { rule: { interval: [{ field: 'minutes', minutesInterval: 30 }] } }, name: 'Every 30 minutes', type: 'n8n-nodes-base.scheduleTrigger', typeVersion: 1.2, position: [0, 200] },
    { parameters: { fileSelector: '/data/knowledge/**/*.{md,txt}', options: {} }, name: 'Read knowledge', type: 'n8n-nodes-base.readWriteFile', typeVersion: 1, position: [220, 100] },
    codeNode('Prepare', 'prepare.js', [440, 100]),
    query('Upsert document', [660, 0]),
    codeNode('Chunks', 'chunks.js', [880, 0]),
    {
      parameters: {
        method: 'POST', url: 'http://litellm:4000/v1/embeddings',
        sendHeaders: true,
        headerParameters: { parameters: [{ name: 'Authorization', value: '=Bearer {{ $env.N8N_LITELLM_KEY }}' }] },
        sendBody: true, specifyBody: 'json',
        jsonBody: '={{ JSON.stringify({ model: "local-embed", input: $json.content }) }}',
        options: {},
      },
      name: 'Embed', type: 'n8n-nodes-base.httpRequest', typeVersion: 4.2, position: [1100, 0],
    },
    codeNode('Insert SQL', 'insert.js', [1320, 0]),
    query('Insert chunk', [1540, 0]),
    codeNode('Prune SQL', 'prune.js', [660, 200]),
    query('Prune', [880, 200]),
  ],
  connections: {
    Manual: { main: [[{ node: 'Read knowledge', type: 'main', index: 0 }]] },
    'Every 30 minutes': { main: [[{ node: 'Read knowledge', type: 'main', index: 0 }]] },
    'Read knowledge': { main: [[{ node: 'Prepare', type: 'main', index: 0 }]] },
    Prepare: { main: [[{ node: 'Upsert document', type: 'main', index: 0 }, { node: 'Prune SQL', type: 'main', index: 0 }]] },
    'Upsert document': { main: [[{ node: 'Chunks', type: 'main', index: 0 }]] },
    Chunks: { main: [[{ node: 'Embed', type: 'main', index: 0 }]] },
    Embed: { main: [[{ node: 'Insert SQL', type: 'main', index: 0 }]] },
    'Insert SQL': { main: [[{ node: 'Insert chunk', type: 'main', index: 0 }]] },
    'Prune SQL': { main: [[{ node: 'Prune', type: 'main', index: 0 }]] },
  },
  settings: { executionOrder: 'v1' },
};
fs.writeFileSync(path.join(__dirname, 'index-knowledge.json'), JSON.stringify(wf, null, 2) + '\n');
console.log('written index-knowledge.json');
