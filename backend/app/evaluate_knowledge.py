"""Evaluate retrieval and source-attributed answers against curated fixtures."""

import argparse
import json
import re

from .copilot import ask_knowledge
from .knowledge import retrieve


CASES = (
    ("Which technique covers repeated password guessing?", "T1110"),
    ("What is password spraying across many accounts?", "T1110.003"),
    ("What is credential stuffing using leaked credentials?", "T1110.004"),
    ("What security reference covers impossible travel?", "T1078"),
    ("How should analysts review OAuth access token theft?", "T1528"),
    ("Which technique covers privilege escalation by account manipulation?", "T1098"),
    ("What ATT&CK technique covers additional cloud roles?", "T1098.003"),
    ("What does NIST recommend for incident response?", "NIST-SP800-61R3"),
    ("Which technique involves one secret attempted against a large number of identities?", "T1110.003"),
    ("What is the account owner's salary?", None),
    ("What is the weather forecast?", None),
)

ANSWER_CASES = (
    ("What is password spraying?", "T1110.003", ("accounts", "identities")),
    ("What is credential stuffing?", "T1110.004", ("reuse", "exposed", "breached", "leaked")),
    ("What is token theft in OAuth?", "T1528", ("token",)),
    ("What is the account owner's salary?", None, ("no matching reference",)),
)


def evaluate(live: bool) -> dict:
    rows, ranks = [], []
    for question, expected in CASES:
        result = retrieve(question)
        ids = list(dict.fromkeys(source["source_id"] for source in result["sources"]))
        rank = ids.index(expected) + 1 if expected in ids else None
        if expected is not None:
            ranks.append(rank)
        passed = not ids if expected is None else rank == 1 and (not live or result["mode"] == "semantic")
        rows.append({"question": question, "expected": expected, "retrieved": ids, "mode": result["mode"], "passed": passed})
    answers = []
    if live:
        for question, expected, fragments in ANSWER_CASES:
            response = ask_knowledge(question, question)
            cited = {source["source_id"] for source in response["sources"]}
            passed = (
                (expected in cited and response["mode"] == "generative" and response["retrieval_mode"] == "semantic")
                if expected else not cited and response["mode"] == "local"
            ) and any(fragment in response["answer"].casefold() for fragment in fragments) and not response["suggested_actions"]
            if expected:
                passed = passed and not re.search(
                    r"\battackers?\s+(correlate|review|inspect|verify)|technique involves reviewing",
                    response["answer"], re.IGNORECASE,
                )
            answers.append({"question": question, "expected": expected, "cited": sorted(cited),
                            "mode": response["mode"], "answer": response["answer"], "passed": passed})
    return {
        "top1_accuracy": sum(rank == 1 for rank in ranks) / len(ranks),
        "mean_reciprocal_rank": sum(1 / rank for rank in ranks if rank) / len(ranks),
        "retrieval_cases": rows, "answer_cases": answers,
        "passed": all(row["passed"] for row in [*rows, *answers]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="Require semantic retrieval and evaluate live LLM answers")
    args = parser.parse_args()
    result = evaluate(args.live)
    print(json.dumps(result, indent=2))
    raise SystemExit(not result["passed"])
