"""Benchmark a running synthetic SentinelAI deployment. Read-only by default."""
import argparse
import concurrent.futures
import json
import math
import os
import statistics
import time

import httpx


def benchmark(url, requests, concurrency, username, password):
    auth = (username, password) if password else None
    endpoints = ("/api/stats", "/api/event-feed?page=1&page_size=10", "/api/dashboard/analytics?hours=24")
    with httpx.Client(base_url=url, auth=auth, timeout=30, trust_env=False,
                      limits=httpx.Limits(max_connections=concurrency)) as client:
        for endpoint in endpoints:
            client.get(endpoint).raise_for_status()

        def measure(index):
            started = time.perf_counter()
            try:
                response = client.get(endpoints[index % len(endpoints)])
                return (time.perf_counter() - started) * 1000, response.status_code == 200
            except httpx.HTTPError:
                return (time.perf_counter() - started) * 1000, False

        started = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(measure, range(requests)))
        duration = time.perf_counter() - started
    latencies = sorted(row[0] for row in results)
    return {"requests": requests, "concurrency": concurrency, "successful": sum(row[1] for row in results),
            "requests_per_second": round(requests / duration, 2), "median_ms": round(statistics.median(latencies), 2),
            "p95_ms": round(latencies[math.ceil(len(latencies) * 0.95) - 1], 2), "max_ms": round(latencies[-1], 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--username", choices=("analyst", "viewer"), default="viewer")
    args = parser.parse_args()
    if not 1 <= args.concurrency <= args.requests <= 10000:
        parser.error("Require 1 <= concurrency <= requests <= 10000")
    result = benchmark(args.url, args.requests, args.concurrency, args.username,
                       os.getenv("SENTINEL_" + args.username.upper() + "_PASSWORD"))
    print(json.dumps(result, indent=2))
    raise SystemExit(result["successful"] != args.requests)


if __name__ == "__main__":
    main()
