"""Provenance: hashed n-gram shingles of sensitive tool outputs, matched fuzzily against egress arguments."""

from __future__ import annotations

import hashlib
import re

SHINGLE_SIZE = 8
_TOKEN = re.compile(r"[a-z0-9@._+-]+")
_EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}")
_LONG_NUMBER = re.compile(r"\d{6,}")
_ATOM_MIN_LEN = 12


def tokens(text: str) -> list[str]:
    """Lower-cased word-ish tokens; punctuation and formatting differences are ignored."""
    return _TOKEN.findall(text.lower())


def _h(parts: list[str]) -> int:
    return int.from_bytes(hashlib.blake2b(" ".join(parts).encode(), digest_size=8).digest(), "big")


def shingles(text: str) -> set[int]:
    """Hashed 8-token windows (a single window for shorter text with at least 3 tokens)."""
    toks = tokens(text)
    if len(toks) >= SHINGLE_SIZE:
        return {_h(toks[i : i + SHINGLE_SIZE]) for i in range(len(toks) - SHINGLE_SIZE + 1)}
    return {_h(toks)} if len(toks) >= 3 else set()


def atoms(text: str) -> set[int]:
    """Hashes of discrete sensitive values: e-mail addresses, long digit runs and long opaque tokens."""
    low = text.lower()
    found = set(_EMAIL.findall(low)) | set(_LONG_NUMBER.findall(low))
    found |= {t for t in tokens(low) if len(t) >= _ATOM_MIN_LEN and "@" not in t and any(c.isdigit() for c in t)}
    return {_h([a]) for a in found}


def overlap(candidate: str, shingle_set: set[int], atom_set: set[int]) -> float:
    """Fraction of the candidate's shingles seen in provenance; 1.0 if any sensitive atom is present."""
    if atom_set and atoms(candidate) & atom_set:
        return 1.0
    cand = shingles(candidate)
    if not cand or not shingle_set:
        return 0.0
    return len(cand & shingle_set) / len(cand)
