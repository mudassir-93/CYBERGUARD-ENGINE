"""Local-first RAG knowledge engine for CyberGuard."""
from .chunker import DocumentChunker
from .context import CitationBuilder, ContextAssembler
from .embeddings import OllamaEmbeddingProvider
from .llm import OllamaLLMProvider
from .loaders import DirectoryKnowledgeSource, DocumentNormalizer
from .models import Chunk, Document, GroundedAnswer, RetrievalResult
from .retrievers import (
    HybridRetriever,
    StoreKeywordRetriever,
    StoreVectorRetriever,
)
from .service import KnowledgeIngestionService, RAGQueryService
from .validator import GroundedAnswerValidator
from .vector_store import VectorStore

__all__ = [
    "Chunk",
    "CitationBuilder",
    "ContextAssembler",
    "DirectoryKnowledgeSource",
    "Document",
    "DocumentChunker",
    "DocumentNormalizer",
    "GroundedAnswer",
    "GroundedAnswerValidator",
    "HybridRetriever",
    "KnowledgeIngestionService",
    "OllamaEmbeddingProvider",
    "OllamaLLMProvider",
    "RAGQueryService",
    "RetrievalResult",
    "StoreKeywordRetriever",
    "StoreVectorRetriever",
    "VectorStore",
]
