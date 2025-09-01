from __future__ import annotations

import argparse
import json
from pathlib import Path
from .config import load_default_config
from .analyzers.static_analyzer import ApkAnalyzer


def run_cli() -> None:
    parser = argparse.ArgumentParser(description="APK Analyzer CLI")
    parser.add_argument("apk", help="Path to APK file")
    parser.add_argument("--pretty", action="store_true", help="Pretty print JSON output")
    args = parser.parse_args()

    path = Path(args.apk)
    if not path.exists():
        raise SystemExit(f"File not found: {path}")
    data = path.read_bytes()
    analyzer = ApkAnalyzer(load_default_config())
    result = analyzer.analyze(data)
    if args.pretty:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result))


