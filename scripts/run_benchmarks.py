#!/usr/bin/env python3
"""Run the component and list VLSE benchmarks and summarize repeated runs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import statistics
import subprocess

SCHEMES = {'component': 'vlse_protocol_benchmark', 'list': 'vlse_list_benchmark'}
SUPPORTED_D = [1, 5, 10, 15, 20, 22, 23, 24, 32]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def save_csv(path, rows):
    if rows:
        with path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)

def main():
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', type=Path, default=repo / 'build-release')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sizes', nargs='+', type=int, default=[16384])
    parser.add_argument('--dmax', nargs='+', type=int, choices=SUPPORTED_D, default=[1])
    parser.add_argument('--seeds', nargs='+', type=int, default=[1, 2, 3])
    parser.add_argument('--queries', type=int, default=1000)
    args = parser.parse_args()
    if min(args.sizes + args.seeds + [args.queries]) < 1 or args.queries > min(args.sizes):
        parser.error('sizes and seeds must be positive; queries must be between 1 and every size')
    for values in [args.sizes, args.dmax, args.seeds]:
        if len(values) != len(set(values)):
            parser.error('sizes, dmax, and seeds must contain distinct values')
    bins = {s: (args.build_dir / 'benchmarks' / exe).resolve() for s, exe in SCHEMES.items()}
    hashes = {s: digest(path) for s, path in bins.items()}
    args.output.mkdir(parents=True, exist_ok=False)
    manifest = dict(sizes=args.sizes, dmax=args.dmax, seeds=args.seeds,
                    queries=args.queries, binary_sha256=hashes,
                    driver_sha256=digest(Path(__file__)))
    (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    records = []
    for n in args.sizes:
        for d in args.dmax:
            for repetition, seed in enumerate(args.seeds):
                order = list(SCHEMES)
                if repetition % 2:
                    order.reverse()
                for scheme in order:
                    if digest(bins[scheme]) != hashes[scheme]:
                        raise RuntimeError('benchmark binary changed during the run')
                    name = f'{scheme}_n{n}_d{d}_seed{seed}'
                    command = [str(bins[scheme]), '--keywords', str(n), '--queries', str(args.queries),
                               '--dmax', str(d), '--seed', str(seed)]
                    print('START', name, flush=True)
                    log = args.output / (name + '.log')
                    with log.open('w') as stream:
                        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True)
                    lines = [line for line in log.read_text().splitlines() if line.startswith('RESULT ')]
                    if len(lines) != 1:
                        raise RuntimeError(f'{name}: expected one RESULT record')
                    raw = dict(field.split('=', 1) for field in lines[0].split()[1:])
                    if int(raw['query_successes']) != args.queries:
                        raise RuntimeError(f'{name}: query validation failed')
                    row = dict(scheme=scheme, n=n, d=d, seed=seed, queries=args.queries,
                               correct_queries=int(raw['query_successes']),
                               setup_ms=float(raw['setup_ms']), tgen_ms=float(raw['tgen_ms']),
                               search_decrypt_ms=float(raw['search_decrypt_ms']),
                               online_ms_per_query=float(raw['online_ms']) / args.queries,
                               serialized_bytes=int(raw['serialized_bytes']),
                               cold_total_bytes=int(raw['cold_total_bytes']),
                               binary_sha256=hashes[scheme], log_sha256=digest(log))
                    (args.output / (name + '.json')).write_text(json.dumps(
                        dict(raw=raw, metrics=row, command=command), indent=2) + '\n')
                    records.append(row)
                    save_csv(args.output / 'per_run.csv', records)
                    print('DONE', name, flush=True)
    groups = {}
    for row in records:
        groups.setdefault((row['n'], row['d'], row['scheme']), []).append(row)
    summary = []
    for (n, d, scheme), items in sorted(groups.items()):
        row = dict(n=n, d=d, scheme=scheme, repeats=len(items),
                   correct_queries=sum(r['correct_queries'] for r in items))
        for metric in ['setup_ms', 'tgen_ms', 'search_decrypt_ms', 'online_ms_per_query',
                       'serialized_bytes', 'cold_total_bytes']:
            values = [r[metric] for r in items]
            row[metric + '_mean'] = statistics.mean(values)
            row[metric + '_sample_sd'] = statistics.stdev(values) if len(values) > 1 else ''
        summary.append(row)
    save_csv(args.output / 'summary.csv', summary)

if __name__ == '__main__':
    main()
