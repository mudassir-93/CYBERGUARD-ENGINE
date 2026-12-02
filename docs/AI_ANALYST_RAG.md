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
| `CYBERGUARD_OLLAMA_TIMEOUT` | `45` | Request timeout in seconds |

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

## API

The loopback-only API exposes:

```http
GET  /api/rag/status
POST /api/rag/query
POST /api/rag/ingest
```

`POST /api/rag/query` accepts `{"question": "...", "limit": 5}` and returns a
grounded answer with citations and an evidence-sufficiency flag.

`POST /api/rag/ingest` accepts `{"identifiers": [...]}` (optional) and indexes
documents into the vector store.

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
