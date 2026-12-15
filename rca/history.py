"""Member 2 - Stage 4: retrieve similar past incidents (TF-IDF + cosine similarity).

Input : current symptoms text (built from service, exception, top log templates) + incident list
Output: list[Hit] ranked by similarity. Evidence only - Member 3 decides how to use it.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Union

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from .models import Incident

MIN_SIMILARITY = 0.12   # weaker matches are noise and must not become evidence
REQUIRED = ("id", "title", "symptoms", "root_cause", "category", "fix")


@dataclass
class Hit:
    incident: Incident
    similarity: float


def load_incidents(source: Union[str, Path, list]) -> list[Incident]:
    """Load incidents from a JSON path or list of dicts; report bad records clearly."""
    rows = source if isinstance(source, list) else json.loads(Path(source).read_text())
    out = []
    for i, r in enumerate(rows):
        miss = [k for k in REQUIRED if k not in r]
        if miss:
            raise ValueError(f"incident #{i} ({r.get('id', '?')}) missing fields: {miss}")
        out.append(Incident(**{k: r[k] for k in REQUIRED}))
    return out


def _clean(text: str) -> str:
    return re.sub(r"<[A-Z*]+>", " ", text)   # drop Drain3 wildcards such as <NUM>


def build_query(service: str, exc_type: str, exc_msg: str, templates: list[str]) -> str:
    """Turn Member 1's output into the symptom text used for retrieval."""
    return " ".join([service, exc_type, exc_msg, *templates])


class IncidentIndex:
    def __init__(self, incidents: list[Incident]) -> None:
        self.incidents = incidents
        self.vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, stop_words="english",
                                   token_pattern=r"[A-Za-z_][A-Za-z0-9_\-\.]+")
        docs = [_clean(f"{i.title} {i.symptoms} {i.root_cause}") for i in incidents]
        self.matrix = self.vec.fit_transform(docs) if docs else None

    def search(self, query: str, k: int = 3, min_sim: float = MIN_SIMILARITY) -> list[Hit]:
        if self.matrix is None or not query.strip():
            return []
        sims = cosine_similarity(self.vec.transform([_clean(query)]), self.matrix)[0]
        order = sims.argsort()[::-1][:k]
        return [Hit(self.incidents[i], float(sims[i])) for i in order if sims[i] >= min_sim]


def retrieve_similar_incidents(current_symptoms: str, incidents: list[Incident],
                               k: int = 3, min_sim: float = MIN_SIMILARITY) -> list[Hit]:
    """Handover function required by the integration plan."""
    return IncidentIndex(incidents).search(current_symptoms, k, min_sim)

