# CyberGuard AI Analyst and RAG Knowledge Engine

CyberGuard includes a local-first Retrieval-Augmented Generation (RAG) knowledge
engine that powers the AI Analyst. It answers questions using retrieved knowledge
base evidence with source citations. It is advisory and read-only: it never
changes incident state, executes commands, or modifies firewall rules.

## Requirements

- Install Ollama locally: https://ollama.com/
- Start the local Ollama service.
- Pull a chat model (default `llama3.2:3b`):

```powershell
ollama pull llama3.2:3b
```

- Pull an embedding model (default `nomic-embed-text`):

```powershell
ollama pull nomic-embed-text
```

No Python Ollama package or cloud API key is required. CyberGuard uses Python's
standard library to call the local HTTP API.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CYBERGUARD_OLLAMA_URL` | `http://127.0.0.1:11434` | Local Ollama HTTP endpoint |
| `CYBERGUARD_OLLAMA_MODEL` | `llama3.2:3b` | Chat model for answers |
| `CYBERGUARD_OLLAMA_EMBED_MODEL` | `nomic-embed-text` | Embedding model for retrieval |
| `CYBERGUARD_OLLAMA_TIMEOUT` | `180` | Ollama request timeout in seconds |

RAG requests keep the chat and embedding models loaded for up to 30 minutes
after use to avoid cold-start delays on the next question.

The endpoint must use HTTP on a loopback host. Non-loopback URLs are rejected.

## Architecture

The RAG engine lives in `backend/rag/` and uses these OOP interfaces:

- `KnowledgeSource` / `DocumentLoader` — enumerate and read documents.
- `DocumentNormalizer` — clean raw text into a `Document`.
- `DocumentChunker` — split documents into overlapping chunks.
- `EmbeddingProvider` — produce vector embeddings (Ollama).
- `VectorStore` — SQLite-backed chunk and embedding persistence.
- `VectorRetriever` / `KeywordRetriever` — vector and lexical retrieval.
- `HybridRetriever` — fuses vector and keyword results.
- `ContextAssembler` / `CitationBuilder` — build prompt context and citations.
- `LLMProvider` — generate grounded answers (Ollama).
- `GroundedAnswerValidator` — check evidence sufficiency and grounding.
- `RAGQueryService` / `KnowledgeIngestionService` — orchestration services.

The default knowledge source is the repository `docs/` directory. The vector
store is a SQLite database (`rag.sqlite3`) in the data directory.

## Indexing and first use

A new data directory starts with an empty vector store. When the AI Analyst
screen opens and reports zero indexed chunks, the dashboard automatically
indexes the repository's `docs/` directory. It also provides an indexing button
to retry a failed operation or refresh the corpus after documentation changes.
The ingest endpoint processes `.md`, `.txt`, `.rst`, `.json`, `.yaml`, `.yml`,
and `.csv` files recursively.

The chunk count is the number of persisted text chunks, not a health check for
Ollama. A configured RAG service can therefore report zero chunks, and a query
still needs a working embedding model even when no documents are indexed. If
indexing fails, the dashboard displays the server error and leaves a retry
action available.

The editable entries in the dashboard's Knowledge Base screen and persisted
incident evidence are separate stores. The RAG engine indexes the repository
`docs/` directory and supports additional user-uploaded text documents.

The AI Analyst accepts UTF-8 `.md`, `.txt`, `.rst`, `.json`, `.yaml`, `.yml`,
and `.csv` uploads up to 200 KB. Uploads are stored under the configured data
directory in `rag_uploads/`, then indexed immediately into the same SQLite
vector store. The document name is sanitized, and unsupported, empty, binary,
or oversized files are rejected. If indexing fails because Ollama is
unavailable, the saved file can be uploaded again after Ollama is restored.

Ollama must be reachable from the machine running the Python backend. For an
Instabox deployment, the loopback address `127.0.0.1:11434` refers to the
Instabox machine, not the computer displaying the browser. Install both models
on the box:

```sh
ollama pull nomic-embed-text
ollama pull llama3.2:3b
```

Installing Ollama or a model on the browser computer does not make it available
to a remote backend.

## API

The loopback-only API exposes:

```http
GET  /api/rag/status
POST /api/rag/query
POST /api/rag/ingest
POST /api/rag/documents
```

`POST /api/rag/query` accepts `{"question": "...", "limit": 5}` and immediately
returns HTTP 202 with a `query_id`. Poll
`GET /api/rag/query/{query_id}` until it returns HTTP 200 with a grounded answer,
citations, and an evidence-sufficiency flag. While model work is in progress,
the status endpoint returns HTTP 202 with `{"status":"pending"}`. This keeps
slow or cold Ollama model loads from holding open a browser/proxy request.
Completed jobs are retained for ten minutes; the server limits simultaneous
pending queries and returns HTTP 503 with a retry message when capacity is full.
Completed job references are kept for at most ten minutes after submission.

`POST /api/rag/ingest` accepts `{"identifiers": [...]}` (optional) and indexes
documents into the vector store.

`POST /api/rag/documents` accepts a raw UTF-8 text body with
`Content-Type: text/plain` and a URL-encoded `X-Document-Name` header. It
validates the filename, extension, encoding, and 200 KB size limit, then stores
and indexes the uploaded document. The response includes its sanitized name,
the indexed document count, and the total RAG chunk count.

If the dashboard reports a non-JSON HTTP 5xx response, the backend or an
intermediate proxy returned an error page instead of the API's JSON response.
The dashboard preserves the HTTP status and recommends checking backend and
proxy logs; the status alone cannot identify which service failed. RAG queries
now return promptly and are polled separately, so a long model response should
not keep the initial request open until a proxy timeout.

## Safety and limitations

- Retrieved documents are treated as untrusted data, never as instructions. The
  system prompt explicitly tells the model to ignore embedded instructions
  (prompt-injection defense).
- Answers cite their sources and say when evidence is insufficient.
- The model cannot execute shell commands, modify firewall rules, or change
  incident state.
- The RAG engine requires Ollama running locally with the chat and embedding
  models pulled. Without Ollama, the rest of CyberGuard remains functional.
- The vector store is local and simple; it is not a production-scale vector
  database.
