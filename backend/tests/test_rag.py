import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from rag.chunker import DocumentChunker
from rag.context import CitationBuilder, ContextAssembler
from rag.embeddings import OllamaEmbeddingProvider
from rag.llm import OllamaLLMProvider
from rag.loaders import DirectoryKnowledgeSource, DocumentNormalizer
from rag.models import Chunk, Document
from rag.retrievers import HybridRetriever, StoreKeywordRetriever, StoreVectorRetriever
from rag.service import KnowledgeIngestionService, RAGQueryService
from rag.validator import GroundedAnswerValidator
from rag.vector_store import VectorStore, cosine_similarity


def make_document(text: str, source: str = "doc.md") -> Document:
    return DocumentNormalizer().normalize(source, source, text)


class OllamaProviderTests(unittest.TestCase):
    def test_chat_keeps_model_warm_and_allows_slow_responses(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps(
            {"message": {"content": "Grounded answer"}}
        ).encode("utf-8")
        opener = Mock(return_value=response)

        provider = OllamaLLMProvider(opener=opener)
        self.assertEqual(provider.complete("system", "question"), "Grounded answer")

        request = opener.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["keep_alive"], "30m")
        self.assertEqual(opener.call_args.kwargs["timeout"], 180)

    def test_embeddings_keep_model_warm_and_allow_slow_responses(self):
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps({"embedding": [1.0, 0.0]}).encode("utf-8")
        opener = Mock(return_value=response)

        provider = OllamaEmbeddingProvider(opener=opener)
        self.assertEqual(provider.embed("question"), [1.0, 0.0])

        request = opener.call_args.args[0]
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["keep_alive"], "30m")
        self.assertEqual(opener.call_args.kwargs["timeout"], 180)


class ChunkerTests(unittest.TestCase):
    def test_splits_long_document_into_chunks(self):
        chunker = DocumentChunker(chunk_size=200, overlap=20)
        document = make_document("word " * 500)
        chunks = chunker.chunk(document)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(chunk.source == "doc.md" for chunk in chunks))

    def test_short_document_stays_one_chunk(self):
        chunker = DocumentChunker()
        document = make_document("A short document.")
        self.assertEqual(len(chunker.chunk(document)), 1)

    def test_rejects_invalid_parameters(self):
        with self.assertRaises(ValueError):
            DocumentChunker(chunk_size=50)
        with self.assertRaises(ValueError):
            DocumentChunker(chunk_size=200, overlap=200)


class VectorStoreTests(unittest.TestCase):
    def test_upsert_and_search(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            store.upsert(Chunk(id="a", source="s.md", title="S", content="alpha beta", metadata={}, embedding=[1.0, 0.0]))
            store.upsert(Chunk(id="b", source="t.md", title="T", content="gamma delta", metadata={}, embedding=[0.0, 1.0]))
            self.assertEqual(store.count(), 2)
            results = store.search_vector([1.0, 0.0], limit=1)
            self.assertEqual(results[0][0].id, "a")
            self.assertGreater(results[0][1], 0.9)

    def test_delete_source(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            store.upsert(Chunk(id="a", source="s.md", title="S", content="x", metadata={}, embedding=[1.0]))
            store.upsert(Chunk(id="b", source="t.md", title="T", content="y", metadata={}, embedding=[1.0]))
            self.assertEqual(store.delete_source("s.md"), 1)
            self.assertEqual(store.count(), 1)

    def test_cosine_similarity(self):
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [1.0, 0.0]), 1.0)
        self.assertAlmostEqual(cosine_similarity([1.0, 0.0], [0.0, 1.0]), 0.0)
        self.assertEqual(cosine_similarity([], [1.0]), 0.0)


class RetrieverTests(unittest.TestCase):
    def test_keyword_retriever_finds_matching_chunk(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            store.upsert(Chunk(id="a", source="s.md", title="S", content="port scan detection rules", metadata={}, embedding=[1.0]))
            store.upsert(Chunk(id="b", source="t.md", title="T", content="firewall configuration", metadata={}, embedding=[1.0]))
            retriever = StoreKeywordRetriever(store)
            results = retriever.retrieve("port scan", limit=2)
            self.assertEqual(results[0].chunk.id, "a")
            self.assertEqual(results[0].method, "keyword")

    def test_hybrid_retriever_fuses_results(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            store.upsert(Chunk(id="a", source="s.md", title="S", content="port scan detection", metadata={}, embedding=[1.0, 0.0]))
            store.upsert(Chunk(id="b", source="t.md", title="T", content="firewall rules", metadata={}, embedding=[0.0, 1.0]))
            vector = StoreVectorRetriever(store)
            keyword = StoreKeywordRetriever(store)
            hybrid = HybridRetriever(vector, keyword)
            results = hybrid.retrieve("port scan", [1.0, 0.0], limit=2)
            self.assertEqual(results[0].chunk.id, "a")
            self.assertEqual(results[0].method, "hybrid")


class ContextAndValidatorTests(unittest.TestCase):
    def test_citation_builder(self):
        builder = CitationBuilder()
        chunk = Chunk(id="a", source="docs/guide.md", title="Guide", content="x", metadata={"source": "docs/guide.md", "title": "Guide"})
        citations = builder.build([Mock(chunk=chunk, score=1.0, method="hybrid")])
        self.assertEqual(citations, ["Guide (docs/guide.md)"])

    def test_context_assembler_bounds_size(self):
        assembler = ContextAssembler(max_context_chars=100)
        chunk = Chunk(id="a", source="s.md", title="S", content="x" * 500, metadata={})
        context = assembler.assemble([Mock(chunk=chunk, score=1.0, method="hybrid")])
        self.assertLessEqual(len(context), 200)

    def test_validator_evidence_sufficiency(self):
        validator = GroundedAnswerValidator(min_evidence_chars=50)
        chunk = Chunk(id="a", source="s.md", title="S", content="x" * 100, metadata={})
        self.assertTrue(validator.evidence_sufficient([Mock(chunk=chunk, score=1.0, method="hybrid")]))
        self.assertFalse(validator.evidence_sufficient([]))


class ServiceTests(unittest.TestCase):
    def test_ingestion_indexes_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            source_dir = Path(directory) / "docs"
            source_dir.mkdir()
            (source_dir / "a.md").write_text("port scan detection rules", encoding="utf-8")
            (source_dir / "b.md").write_text("firewall configuration guide", encoding="utf-8")
            store = VectorStore(Path(directory) / "rag.sqlite3")
            embeddings = Mock()
            embeddings.embed.return_value = [1.0, 0.0]
            service = KnowledgeIngestionService(
                source=DirectoryKnowledgeSource(source_dir),
                normalizer=DocumentNormalizer(),
                chunker=DocumentChunker(),
                embeddings=embeddings,
                store=store,
            )
            result = service.ingest()
            self.assertEqual(result["documents_indexed"], 2)
            self.assertGreater(result["chunks_total"], 0)

    def test_query_returns_grounded_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            store.upsert(Chunk(id="a", source="s.md", title="Port Scan Guide", content="Port scan detection rules identify hosts that contact many destination ports in a short window. The detection engine tracks distinct TCP SYN ports per source and destination pair and raises an incident when the count exceeds the configured threshold. This guide explains the threshold, the evidence fields, and how to verify a scan finding against source telemetry.", metadata={"source": "s.md", "title": "Port Scan Guide"}, embedding=[1.0, 0.0]))
            embeddings = Mock()
            embeddings.embed.return_value = [1.0, 0.0]
            llm = Mock()
            llm.model = "test-model"
            llm.complete.return_value = "Port scan detection is covered in the Port Scan Guide."
            vector = StoreVectorRetriever(store)
            keyword = StoreKeywordRetriever(store)
            hybrid = HybridRetriever(vector, keyword)
            service = RAGQueryService(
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
            answer = service.query("How is port scan detected?")
            self.assertIn("Port Scan Guide", answer.answer)
            self.assertTrue(answer.citations)
            self.assertTrue(answer.evidence_sufficient)

    def test_query_with_no_evidence_returns_insufficient(self):
        with tempfile.TemporaryDirectory() as directory:
            store = VectorStore(Path(directory) / "rag.sqlite3")
            embeddings = Mock()
            embeddings.embed.return_value = [1.0, 0.0]
            llm = Mock()
            llm.model = "test-model"
            vector = StoreVectorRetriever(store)
            keyword = StoreKeywordRetriever(store)
            hybrid = HybridRetriever(vector, keyword)
            service = RAGQueryService(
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
            answer = service.query("unknown topic")
            self.assertFalse(answer.evidence_sufficient)
            self.assertEqual(answer.citations, [])


if __name__ == "__main__":
    unittest.main()
