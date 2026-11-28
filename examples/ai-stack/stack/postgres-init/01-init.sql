-- Runs once, when the database volume is first created.
CREATE DATABASE litellm;
CREATE DATABASE n8n;
\c ai
CREATE EXTENSION IF NOT EXISTS vector;
