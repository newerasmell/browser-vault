-- RAG schema in the `ai` database (idempotent: also applied by hand to an
-- existing database, see the guide). Embeddings: bge-m3 → 1024 dims.
CREATE EXTENSION IF NOT EXISTS vector;

-- One row per source file (knowledge/…). `sha256` detects changes.
CREATE TABLE IF NOT EXISTS documents (
    id          bigserial PRIMARY KEY,
    path        text        NOT NULL UNIQUE,
    sha256      text        NOT NULL,
    title       text,
    bytes       bigint,
    metadata    jsonb       NOT NULL DEFAULT '{}',
    indexed_at  timestamptz NOT NULL DEFAULT now()
);

-- Pieces of a document with their embedding.
CREATE TABLE IF NOT EXISTS chunks (
    id           bigserial PRIMARY KEY,
    document_id  bigint       NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    ordinal      int          NOT NULL,
    content      text         NOT NULL,
    embedding    vector(1024) NOT NULL,
    metadata     jsonb        NOT NULL DEFAULT '{}',
    UNIQUE (document_id, ordinal)
);

-- Approximate nearest neighbours by cosine distance.
CREATE INDEX IF NOT EXISTS chunks_embedding_hnsw
    ON chunks USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);
CREATE INDEX IF NOT EXISTS chunks_document_id ON chunks (document_id);

-- Upsert a file; returns its id only when it is new or changed (and then
-- drops its old chunks), so unchanged files are skipped by the indexer.
CREATE OR REPLACE FUNCTION upsert_document(p_path text, p_sha256 text, p_title text, p_bytes bigint)
RETURNS TABLE (document_id bigint) LANGUAGE plpgsql AS $$
BEGIN
    RETURN QUERY
    WITH up AS (
        INSERT INTO documents (path, sha256, title, bytes)
        VALUES (p_path, p_sha256, p_title, p_bytes)
        ON CONFLICT (path) DO UPDATE
            SET sha256 = EXCLUDED.sha256, title = EXCLUDED.title,
                bytes = EXCLUDED.bytes, indexed_at = now()
            WHERE documents.sha256 IS DISTINCT FROM EXCLUDED.sha256
        RETURNING id
    ), gone AS (
        DELETE FROM chunks WHERE chunks.document_id IN (SELECT id FROM up)
    )
    SELECT id FROM up;
END $$;

-- Remove documents whose files no longer exist (pass the current paths).
CREATE OR REPLACE FUNCTION prune_documents(p_paths text[])
RETURNS bigint LANGUAGE sql AS $$
    WITH d AS (DELETE FROM documents WHERE NOT (path = ANY (p_paths)) RETURNING 1)
    SELECT count(*) FROM d;
$$;

-- Top-k chunks for a query embedding (cosine similarity, 1 = identical).
CREATE OR REPLACE FUNCTION match_chunks(p_query vector(1024), p_k int DEFAULT 5)
RETURNS TABLE (chunk_id bigint, path text, ordinal int, content text, similarity double precision)
LANGUAGE sql STABLE AS $$
    SELECT c.id, d.path, c.ordinal, c.content, 1 - (c.embedding <=> p_query)
    FROM chunks c JOIN documents d ON d.id = c.document_id
    ORDER BY c.embedding <=> p_query
    LIMIT p_k;
$$;
