"""Factory that wires the RAG knowledge engine with sensible defaults."""
from __future__ import annotations

import os
from pathlib import Path

from .chunker import DocumentChunker
from .context import CitationBuilder, ContextAssembler
from .embeddings import OllamaEmbeddingProvider
from .llm import OllamaLLMProvider
from .loaders import DirectoryKnowledgeSource, DocumentNormalizer
from .retrievers import HybridRetriever, StoreKeywordRetriever, StoreVectorRetriever
from .service import KnowledgeIngestionService, RAGQueryService
from .validator import GroundedAnswerValidator
from .vector_store import VectorStore


def default_knowledge_root() -> Path:
    """Return the default knowledge base directory (repo docs)."""
    return Path(__file__).resolve().parents[2] / "docs"


def build_rag_services(
    data_directory: str | Path | None = None,
    knowledge_root: str | Path | None = None,
    ollama_url: str | None = None,
    llm_model: str | None = None,
) -> dict[str, object]:
    """Build a fully wired RAG service bundle.

    Returns a dict with the store, repository ingestion, upload ingestion, and
    query services. The Ollama providers are constructed without requiring a
    running Ollama instance so the rest of the app works without Ollama.
    """
    base = Path(data_directory) if data_directory else Path(
        os.environ.get("CYBERGUARD_DATA_DIR", Path(__file__).resolve().parents[2] / "data")
    )
    store = VectorStore(base / "rag.sqlite3")
    embeddings = OllamaEmbeddingProvider(base_url=ollama_url)
    llm = OllamaLLMProvider(base_url=ollama_url, model=llm_model)
    vector = StoreVectorRetriever(store)
    keyword = StoreKeywordRetriever(store)
    hybrid = HybridRetriever(vector, keyword)
    normalizer = DocumentNormalizer()
    chunker = DocumentChunker()
    ingestion = KnowledgeIngestionService(
        source=DirectoryKnowledgeSource(knowledge_root or default_knowledge_root()),
        normalizer=normalizer,
        chunker=chunker,
        embeddings=embeddings,
        store=store,
    )
    upload_ingestion = KnowledgeIngestionService(
        source=DirectoryKnowledgeSource(base / "rag_uploads"),
        normalizer=normalizer,
        chunker=chunker,
        embeddings=embeddings,
        store=store,
    )
    query = RAGQueryService(
        store=store,
        embeddings=embeddings,
        vector_retriever=vector,
        keyword_retriever=keyword,
        hybrid_retriever=hybrid,
        context_assembler=ContextAssembler(),
        citation_builder=CitationBuilder(),
        llm=llm,
        validator=GroundedAnswerValidator(),
    )
    return {
        "store": store,
        "ingestion": ingestion,
        "upload_ingestion": upload_ingestion,
        "query": query,
    }
