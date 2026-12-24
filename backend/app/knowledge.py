"""Local vector retrieval over curated, attributed security references."""

import hashlib
import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import httpx
import numpy as np


CORPUS = Path(__file__).with_name("security_knowledge.json")
EMBEDDING_MODEL = "ai/nomic-embed-text-v1.5:137M-F16"
DEFAULT_INDEX = Path(__file__).resolve().parents[1] / "knowledge_vectors.db"
SEMANTIC_MATCH_THRESHOLD = 0.65


def documents():
    return json.loads(CORPUS.read_text(encoding="utf-8"))


def chunks():
    return [
        {
            "id": f"{document['id']}:{index}",
            "source_id": document["id"],
            "title": document["title"],
            "url": document["url"],
            "heading": section["heading"],
            "text": section["text"],
            "embedding_text": " ".join([document["title"], *document["aliases"], section["heading"], section["text"]]),
        }
        for document in documents()
        for index, section in enumerate(document["sections"])
    ]


def matching_topics(text: str) -> set[str]:
    normalized = re.sub(r"\s+", " ", text.casefold().replace("_", " "))
    return {
        doc["id"] for doc in documents()
        if any(re.search(r"(?<!\w)" + re.escape(term.casefold()) + r"(?!\w)", normalized)
               for term in [doc["id"], *doc["aliases"]])
    }


def knowledge_query(question: str, event_type: str) -> str | None:
    normalized = question.casefold()
    explicit_reference = re.search(r"\b(mitre|nist|techniques?|references?|guidance|mitigation)\b|att&ck", normalized)
    if explicit_reference and re.search(r"\b(this case|this event|this investigation)\b", normalized):
        return f"{event_type.replace('_', ' ')} security technique and analyst review"
    if explicit_reference:
        return question
    if re.search(r"\b(risk score|this case|this event|this investigation|recommended actions)\b", normalized):
        return None
    if matching_topics(question):
        return question
    return None


def embed(texts: list[str], *, query: bool = False) -> np.ndarray:
    prefix = "search_query: " if query else "search_document: "
    response = httpx.post(
        os.getenv("SENTINEL_MODEL_BASE_URL", "http://127.0.0.1:12434").rstrip("/") + "/engines/llama.cpp/v1/embeddings",
        json={"model": EMBEDDING_MODEL, "input": [prefix + text for text in texts]},
        timeout=60,
    )
    response.raise_for_status()
    items = sorted(response.json()["data"], key=lambda item: item["index"])
    if [item["index"] for item in items] != list(range(len(texts))):
        raise ValueError("Unexpected embedding indexes")
    matrix = np.asarray([item["embedding"] for item in items], dtype=np.float32)
    if matrix.ndim != 2 or not matrix.shape[1] or not np.isfinite(matrix).all():
        raise ValueError("Invalid embedding matrix")
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    if np.any(norms == 0):
        raise ValueError("Empty embedding")
    return matrix / norms


def document_vectors(records: list[dict]) -> np.ndarray:
    index_path = os.getenv("SENTINEL_KNOWLEDGE_INDEX", str(DEFAULT_INDEX))
    fingerprint = hashlib.sha256(
        (EMBEDDING_MODEL + "\n" + json.dumps(records, sort_keys=True)).encode()
    ).hexdigest()
    with closing(sqlite3.connect(index_path, timeout=10)) as db:
        db.execute("CREATE TABLE IF NOT EXISTS embeddings (fingerprint TEXT PRIMARY KEY, vectors TEXT NOT NULL)")
        row = db.execute("SELECT vectors FROM embeddings WHERE fingerprint = ?", (fingerprint,)).fetchone()
        if row is not None:
            matrix = np.asarray(json.loads(row[0]), dtype=np.float32)
            if matrix.ndim == 2 and matrix.shape[0] == len(records) and np.isfinite(matrix).all():
                return matrix
        matrix = embed([record["embedding_text"] for record in records])
        with db:
            db.execute("DELETE FROM embeddings WHERE fingerprint != ?", (fingerprint,))
            db.execute("INSERT OR REPLACE INTO embeddings VALUES (?, ?)", (fingerprint, json.dumps(matrix.tolist())))
        return matrix


def retrieve(query: str, limit: int = 3) -> dict:
    topics = matching_topics(query)
    records = chunks()
    try:
        vectors = document_vectors(records)
        query_vector = embed([query], query=True)[0]
        similarities = vectors @ query_vector
        mode = "semantic"
    except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error):
        # An unavailable local model still permits explicit, attributed lookup.
        similarities = np.zeros(len(records))
        mode = "topic_lookup"
    ranked = sorted(
        (
            index for index, record in enumerate(records)
            if record["source_id"] in topics or (
                not topics and mode == "semantic" and similarities[index] >= SEMANTIC_MATCH_THRESHOLD
            )
        ),
        key=lambda index: (-float(similarities[index]), index),
    )
    sources = [
        {
            **{key: value for key, value in records[index].items() if key != "embedding_text"},
            "similarity": round(float(similarities[index]), 4) if mode == "semantic" else None,
        }
        for index in ranked[:limit]
    ]
    return {"mode": mode if sources else "no_match", "sources": sources}
